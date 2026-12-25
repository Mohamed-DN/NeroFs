// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Mohamed-DN and NeroFS contributors
// Additional permission under AGPL-3.0 section 7: NeroFS Plugin Exception 1.0 (LICENSE-EXCEPTION.md)

//! Tests of the search for what a person deleted (`plan/phase-3/WP-3-MY-VERSIONS.md`, section 4). The bin is laid out as
//! `packaging/smb-bridge/nerosmb-deleted` says.

use std::cell::Cell;

use nerofs_core::ErrorKind;
use nerofs_core::id::InodeId;
use nerofs_metadata::schema::{QuotaLimits, QuotaSubject};

use super::my_versions::{ANNA, BRUNO, anna, bins, file, folder, home};
use super::object::ObjVfs;
use super::recover::{body, find, names, path, snap};
use super::wp25d_domains::{Setup, kind, root};
use crate::vfs::{FoundIn, FoundList, InBin};

const BIN: Option<&[u8]> = Some(b"anna");

fn search(v: &ObjVfs, bin: Option<&[u8]>, name: &str) -> FoundList {
    v.find_for(&anna(), bin, name, &|| false).unwrap()
}

fn text(path: &[Vec<u8>]) -> String {
    path.iter()
        .map(|n| String::from_utf8_lossy(n).into_owned())
        .collect::<Vec<_>>()
        .join("/")
}

/// Path, whether it is in the bin, and whether something is there today.
fn rows(list: &FoundList) -> Vec<(String, bool, bool)> {
    let mut all: Vec<_> = list
        .found
        .iter()
        .map(|f| {
            (
                text(&f.path),
                matches!(f.place, FoundIn::Bin(_)),
                f.there_today,
            )
        })
        .collect();
    all.sort();
    all
}

fn row(path: &str, in_bin: bool, there_today: bool) -> (String, bool, bool) {
    (path.to_owned(), in_bin, there_today)
}

/// What the bin has at `at`.
fn in_bin(v: &ObjVfs, at: &str) -> InBin {
    let ino = find(v, &format!("open/anna/.nerosmb-deleted/anna/{at}"));
    InBin {
        path: path(at),
        ino,
        change: v.getattr(ino).unwrap().change,
    }
}

#[test]
fn the_bin_and_the_days_are_one_list() {
    let t = Setup::new(0x3EC_2001);
    let v = t.open();
    let home = home(&v);
    let docs = folder(&v, home, "docs", ANNA, 0o700);
    for name in ["Straße.txt", "kept.txt", "over-nfs.txt"] {
        file(&v, docs, name, ANNA, 0o600);
    }
    let trip = folder(&v, home, "trip", ANNA, 0o700);
    file(&v, trip, "one.jpg", ANNA, 0o600);
    file(&v, trip, "bruno.jpg", BRUNO, 0o644);
    file(&v, docs, "his.txt", BRUNO, 0o666);
    let day = snap(&v, "one");

    // As the bridge does it: a move into the bin, with the folders on the way.
    let (mine, his) = bins(&v, home);
    let was = folder(&v, mine, "docs", ANNA, 0o700);
    v.rename(
        &root(),
        docs,
        "Straße.txt".as_bytes(),
        was,
        "Straße.txt".as_bytes(),
    )
    .unwrap();
    v.rename(&root(), home, b"trip", mine, b"trip").unwrap();
    file(&v, mine, ".smbdeleteAAA1", ANNA, 0o600);
    file(&v, his, "secret.txt", ANNA, 0o600);
    v.unlink(&root(), docs, b"over-nfs.txt").unwrap();
    v.unlink(&root(), docs, b"his.txt").unwrap();

    // Without a name: what was deleted, each once, and a deleted folder as one row.
    let all = search(&v, BIN, "");
    let wanted = [
        row("docs/Straße.txt", true, false),
        row("docs/over-nfs.txt", false, false),
        row("trip", true, false),
    ];
    assert_eq!(rows(&all), wanted);
    assert!(all.complete);
    assert_eq!(all.nameless, 1);
    let trip = all.found.iter().find(|f| f.path == path("trip")).unwrap();
    assert_eq!((trip.files, trip.size), (Some(1), 11));

    // By name, also what is still there. Letters are compared as people do.
    assert_eq!(
        rows(&search(&v, BIN, "STRA")),
        [row("docs/Straße.txt", true, false)]
    );
    let jpg = [row("trip/one.jpg", true, false)];
    assert_eq!(rows(&search(&v, BIN, ".JPG")), jpg);
    let kept = search(&v, BIN, "kept");
    assert_eq!(rows(&kept), [row("docs/kept.txt", false, true)]);
    assert!(matches!(&kept.found[0].place, FoundIn::Day(d) if d.snapshot_id == day));
    for nobodys in ["his", "secret", "nerosmb", "bruno", "smbdelete"] {
        assert_eq!(rows(&search(&v, BIN, nobodys)), [], "{nobodys}");
    }

    // Without the bin nothing says that there is one. What is in it was not deleted, for the days.
    assert_eq!(
        rows(&search(&v, None, "")),
        [row("docs/over-nfs.txt", false, false)]
    );
    assert_eq!(search(&v, None, "").nameless, 0);
}

#[test]
fn a_row_of_a_day_follows_the_rights_of_today() {
    let t = Setup::new(0x3EC_2002);
    let v = t.open();
    let home = home(&v);
    let closed = folder(&v, home, "closed", ANNA, 0o700);
    file(&v, closed, "inside", ANNA, 0o600);
    file(&v, home, "given", ANNA, 0o600);
    file(&v, home, "moved", ANNA, 0o600);
    file(&v, home, "gone", ANNA, 0o600);
    snap(&v, "one");
    file(&v, home, "later", ANNA, 0o600);
    snap(&v, "two");
    v.setattr(&root(), closed, super::recover::owned(0, 0, 0o700))
        .unwrap();
    v.setattr(
        &root(),
        find(&v, "open/anna/given"),
        super::recover::owned(BRUNO, BRUNO, 0o600),
    )
    .unwrap();
    v.rename(&root(), home, b"moved", home, b"elsewhere")
        .unwrap();
    v.unlink(&root(), home, b"gone").unwrap();
    v.unlink(&root(), home, b"later").unwrap();
    // Newest first, each once, from the newest day that has it.
    let all = search(&v, None, "");
    assert_eq!(
        rows(&all),
        [row("gone", false, false), row("later", false, false)]
    );
    let days = v.days_for(&anna()).unwrap();
    for found in &all.found {
        assert_eq!(found.place, FoundIn::Day(days[1].clone()));
        assert_eq!(found.at, days[1].created);
    }
    // By its old name, what was moved is found too.
    assert_eq!(
        rows(&search(&v, None, "moved")),
        [row("moved", false, false)]
    );
    for not_hers in ["inside", "closed", "given"] {
        assert_eq!(rows(&search(&v, None, not_hers)), [], "{not_hers}");
    }
}

#[test]
fn it_goes_back_to_where_it_was_and_replaces_nothing() {
    let t = Setup::new(0x3EC_2004);
    let v = t.open();
    let home = home(&v);
    let (mine, _) = bins(&v, home);
    let a = folder(&v, mine, "a", ANNA, 0o700);
    let b = folder(&v, a, "b", ANNA, 0o700);
    let f = file(&v, b, "x.txt", ANNA, 0o640);
    let take = |what: &InBin| v.take_from_bin(&anna(), b"anna", what, "then");
    let what = in_bin(&v, "a/b/x.txt");
    // The folders on the way are gone, and are made again for her alone. It works also when her limit is full.
    v.set_quota_accounting(true).unwrap();
    v.set_quota(
        QuotaSubject::User(ANNA),
        QuotaLimits {
            bytes: Some(1),
            inodes: None,
        },
    )
    .unwrap();
    assert_eq!(text(&take(&what).unwrap()), "a/b/x.txt");
    assert_eq!(find(&v, "open/anna/a/b/x.txt"), f);
    let attr = v.getattr(find(&v, "open/anna/a")).unwrap();
    assert_eq!((attr.uid, attr.mode), (ANNA, 0o700));
    assert_eq!(names(&v, b), [""; 0]);
    // The same request again finds nothing, and moves nothing else that has the name by now.
    assert_eq!(kind(take(&what)), ErrorKind::NotFound);
    let other = v.create(&root(), b, b"x.txt", 0o600).unwrap().ino;
    v.setattr(&root(), other, super::recover::owned(ANNA, ANNA, 0o600))
        .unwrap();
    assert_eq!(kind(take(&what)), ErrorKind::NotFound);
    // It gets another name if that one is taken.
    let what = in_bin(&v, "a/b/x.txt");
    assert_eq!(text(&take(&what).unwrap()), "a/b/x (then).txt");
    assert_eq!(body(&v, "open/anna/a/b/x.txt"), b"old x.txt");
}

#[test]
fn a_whole_folder_goes_back() {
    let t = Setup::new(0x3EC_2005);
    let v = t.open();
    let home = home(&v);
    let (mine, _) = bins(&v, home);
    let trip = folder(&v, mine, "trip", ANNA, 0o700);
    let day = folder(&v, trip, "day one", ANNA, 0o700);
    file(&v, day, "1.jpg", ANNA, 0o600);
    file(&v, trip, "2.jpg", ANNA, 0o600);
    let all = search(&v, BIN, "");
    let FoundIn::Bin(what) = &all.found[0].place else {
        unreachable!()
    };
    let now = v.take_from_bin(&anna(), b"anna", what, "then").unwrap();
    assert_eq!(text(&now), "trip");
    assert_eq!(names(&v, find(&v, "open/anna/trip")), ["2.jpg", "day one"]);
    assert_eq!(rows(&search(&v, BIN, "")), []);
}

#[test]
fn nothing_leads_out_of_the_bin_or_the_share() {
    let t = Setup::new(0x3EC_2006);
    let v = t.open();
    let home = home(&v);
    let (mine, his) = bins(&v, home);
    file(&v, his, "secret", ANNA, 0o600);
    file(&v, mine, "f", ANNA, 0o600);
    let bruno = file(&v, mine, "brunos", BRUNO, 0o666);
    let link = v.symlink(&root(), mine, b"link", b"../bruno").unwrap();
    v.setattr(&root(), link.ino, super::recover::owned(ANNA, ANNA, 0o777))
        .unwrap();
    let secret = v.lookup(&root(), his, b"secret").unwrap();
    let to = |at: &str, ino: InodeId| InBin {
        path: at.split('/').map(|n| n.as_bytes().to_vec()).collect(),
        ino,
        change: v.getattr(ino).unwrap().change,
    };
    let f = find(&v, "open/anna/.nerosmb-deleted/anna/f");
    for what in [
        to("../bruno/secret", secret.ino),
        to("link/secret", secret.ino),
        to("link", link.ino),
        to("brunos", bruno),
        to("", mine),
        to("./f", f),
        to(".nerosmb-deleted/f", f),
        to("f", secret.ino),
        InBin {
            path: Vec::new(),
            ino: mine,
            change: 1,
        },
    ] {
        let done = v.take_from_bin(&anna(), b"anna", &what, "then");
        assert_eq!(kind(done), ErrorKind::NotFound, "{what:?}");
    }
    assert_eq!(names(&v, home), [".nerosmb-deleted"]);
    assert_eq!(rows(&search(&v, BIN, "")), [row("f", true, false)]);

    // A link in the place of the bin is no bin.
    v.rename(&root(), home, b".nerosmb-deleted", home, b"x")
        .unwrap();
    v.symlink(&root(), home, b".nerosmb-deleted", b"x").unwrap();
    assert_eq!(rows(&search(&v, BIN, "")), []);
}

#[test]
fn if_it_cannot_go_back_no_folder_is_left() {
    let t = Setup::new(0x3EC_2007);
    let v = t.open();
    let home = home(&v);
    let (mine, _) = bins(&v, home);
    let a = folder(&v, mine, "a", ANNA, 0o700);
    // She may not take anything out of this folder.
    let b = folder(&v, a, "b", ANNA, 0o500);
    file(&v, b, "x", ANNA, 0o600);
    let done = v.take_from_bin(&anna(), b"anna", &in_bin(&v, "a/b/x"), "then");
    assert_eq!(kind(done), ErrorKind::NotFound);
    assert_eq!(names(&v, home), [".nerosmb-deleted"]);
    // A file has the name of a folder on the way.
    v.setattr(&root(), b, super::recover::owned(ANNA, ANNA, 0o700))
        .unwrap();
    file(&v, home, "a", ANNA, 0o600);
    let done = v.take_from_bin(&anna(), b"anna", &in_bin(&v, "a/b/x"), "then");
    assert_eq!(kind(done), ErrorKind::InvalidArgument);
    assert_eq!(names(&v, b), ["x"]);
}

#[test]
fn a_search_that_is_stopped_says_so() {
    let t = Setup::new(0x3EC_2008);
    let v = t.open();
    let home = home(&v);
    let (mine, _) = bins(&v, home);
    for n in 0..20 {
        file(&v, mine, &format!("{n}"), ANNA, 0o600);
    }
    let left = Cell::new(5);
    let stop = || {
        left.set(left.get() - 1);
        left.get() < 0
    };
    let list = v.find_for(&anna(), BIN, "", &stop).unwrap();
    assert!(!list.complete);
    assert_eq!(list.found.len(), 5);
    // Long names far down: the paths together have a limit too.
    let mut at = mine;
    for n in 0..90 {
        at = folder(&v, at, &format!("{n:0>250}"), ANNA, 0o700);
    }
    for n in 0..200 {
        file(&v, at, &format!("long{n:0>240}"), ANNA, 0o600);
    }
    let list = search(&v, BIN, "long");
    let bytes: usize = list.found.iter().flat_map(|f| &f.path).map(Vec::len).sum();
    assert!(!list.complete && bytes < 5 << 20, "{bytes}");
    assert!(list.found.len() > 100);
    // Nested deeper than anybody looks.
    let mut at = mine;
    for _ in 0..105 {
        at = folder(&v, at, "d", ANNA, 0o700);
    }
    let list = search(&v, BIN, "never");
    assert_eq!((list.complete, list.found.len()), (false, 0));
}
