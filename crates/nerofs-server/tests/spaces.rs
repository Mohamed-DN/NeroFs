// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Mohamed-DN and NeroFS contributors
// Additional permission under AGPL-3.0 section 7: NeroFS Plugin Exception 1.0 (LICENSE-EXCEPTION.md)

//! File spaces on a real dataset (`plan/phase-3/WP-3-SPACES.md`): the ceilings, the names, the ids, and a server
//! that dies at every step. What a client of a space sees is in `nfs3.rs`, the sockets and the command are in
//! `admin.rs`.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    reason = "test helpers; a failure is a failed test"
)]

use std::path::Path;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};

use nerofs_api::{FileSpace, SpaceChange};
use nerofs_core::config::Config;
use nerofs_core::durability::Durability;
use nerofs_core::id::{DatasetId, InodeId};
use nerofs_core::principal::{AccessFlags, AccessMask, Principal};
use nerofs_core::{Error, ErrorKind, Result};
use nerofs_nfs::Dataset;
use nerofs_nfs::export::{CREATE_VERIFIER_LEN, ExportTable, Resolved, SharedExports};
use nerofs_nfs::handle::HandleRegistry;
use nerofs_server::{NfsStack, SpaceError, Spaces};
use nerofs_vfs::vfs::{DirPage, Limits, PathConf, WriteReply};
use nerofs_vfs::{Attr, Gone, Moved, SetAttr, StatFs};

const GIB: u128 = 1 << 30;
const FIRST: u32 = 1_900_000_000;

fn config(root: &Path, more: &str) -> Config {
    let r = root.display();
    Config::from_toml_str(&format!(
        "config_version = 2\n\
         [[zone]]\nname = \"bridge\"\ntrusted = true\ncidrs = [\"127.0.0.1/32\"]\n\
         [[dataset]]\nname = \"people\"\njournal_dir = \"{r}/j\"\nmetadata_dir = \"{r}/m\"\ndata_dir = \"{r}/d\"\n\
         [spaces]\ndataset = \"people\"\nzones = [\"bridge\"]\nmax_spaces = 4\nmax_space_gib = 10\nmax_total_gib = 25\n{more}"
    ))
    .unwrap()
}

fn code(result: std::result::Result<SpaceChange, SpaceError>) -> &'static str {
    match result.unwrap_err() {
        SpaceError::Refused { code, .. } => code,
        SpaceError::Engine(e) => panic!("{e}"),
    }
}

fn listed(spaces: &Spaces) -> Vec<(String, u32, bool)> {
    let told = |s: FileSpace| (s.name, s.id, s.open);
    spaces
        .list()
        .unwrap()
        .spaces
        .into_iter()
        .map(told)
        .collect()
}

#[test]
fn the_ceilings_the_names_and_the_ids_hold() {
    let dir = tempfile::tempdir().unwrap();
    let stack = NfsStack::open(&config(dir.path(), "")).unwrap();
    let spaces = stack.spaces().unwrap();
    assert!(spaces.list().unwrap().spaces.is_empty());

    let anna = spaces.create("anna", 10 * GIB, false).unwrap();
    assert!(anna.changed);
    assert_eq!((anna.space.id, anna.space.open), (FIRST, true));
    assert_eq!(anna.space.space_limit.0, 10 * GIB);
    // Asked twice, it is there once. Asked for something else, it is refused.
    let again = spaces.create("anna", 10 * GIB, false).unwrap();
    assert_eq!((again.changed, again.space), (false, anna.space));
    assert_eq!(code(spaces.create("anna", 9 * GIB, false)), "space_exists");
    for bad in ["", "root", "../x", "Anna", "a/b", "nerofs"] {
        assert_eq!(code(spaces.create(bad, GIB, false)), "bad_name", "{bad:?}");
    }
    for bad in [0, 1000, 10 * GIB + 1, u128::MAX] {
        assert_eq!(code(spaces.create("bruno", bad, false)), "bad_size");
        assert_eq!(code(spaces.limit("anna", None, bad, false)), "bad_size");
    }

    // The sum of the limits.
    spaces.create("bruno", 10 * GIB, false).unwrap();
    assert_eq!(
        code(spaces.create("carla", 6 * GIB, false)),
        "total_reached"
    );
    spaces.create("carla", 5 * GIB, false).unwrap();
    assert_eq!(
        code(spaces.limit("carla", None, 6 * GIB, false)),
        "total_reached"
    );
    assert!(spaces.limit("bruno", None, 4 * GIB, false).unwrap().changed);
    assert!(!spaces.limit("bruno", None, 4 * GIB, false).unwrap().changed);
    spaces.limit("carla", None, 6 * GIB, false).unwrap();
    assert_eq!(spaces.list().unwrap().promised.0, 20 * GIB);

    // A closed space still counts, and its name stays taken.
    let closed = spaces.close("anna", None, false).unwrap();
    assert_eq!((closed.changed, closed.space.export), (true, None));
    assert!(!spaces.close("anna", Some(FIRST), false).unwrap().changed);
    assert_eq!(code(spaces.create("anna", GIB, false)), "name_closed");
    assert_eq!(code(spaces.create("dora", 6 * GIB, false)), "total_reached");
    let second = spaces.create("anna", GIB, true).unwrap().space;
    assert_eq!(second.id, FIRST + 3);
    assert_eq!(code(spaces.create("dora", GIB, false)), "too_many_spaces");

    // An order for the first one does nothing to the second.
    assert!(!spaces.close("anna", Some(FIRST), false).unwrap().changed);
    assert_eq!(
        code(spaces.close("anna", Some(FIRST + 1), false)),
        "no_such_space"
    );
    assert_eq!(
        code(spaces.limit("anna", Some(FIRST + 1), GIB, false)),
        "no_such_space"
    );
    assert_eq!(code(spaces.open("anna", Some(FIRST))), "name_in_use");
    spaces.close("anna", None, false).unwrap();
    assert_eq!(code(spaces.open("anna", None)), "which_space");
    assert!(spaces.open("anna", Some(FIRST)).unwrap().changed);
    assert!(!spaces.open("anna", None).unwrap().changed);

    let before = listed(&spaces);
    let names: Vec<_> = before
        .iter()
        .map(|(n, id, open)| (n.as_str(), id - FIRST, *open))
        .collect();
    let want = [
        ("anna", 0, true),
        ("anna", 3, false),
        ("bruno", 1, true),
        ("carla", 2, true),
    ];
    assert_eq!(names, want);
    drop(spaces);
    stack.close().unwrap();

    // The dataset is the only list.
    let stack = NfsStack::open(&config(dir.path(), "")).unwrap();
    let spaces = stack.spaces().unwrap();
    assert_eq!(listed(&spaces), before);
    assert_eq!(spaces.list().unwrap().promised.0, 21 * GIB);
    drop(spaces);
    stack.close().unwrap();
}

#[test]
fn an_id_never_comes_back_also_after_its_space_was_deleted() {
    let dir = tempfile::tempdir().unwrap();
    let stack = NfsStack::open(&config(dir.path(), "")).unwrap();
    let spaces = stack.spaces().unwrap();
    let last = spaces.create("anna", GIB, false).unwrap().space.id;
    spaces.close("anna", None, false).unwrap();
    // As root would delete it by hand.
    let vfs = Arc::clone(stack.dataset("people").unwrap().vfs().unwrap());
    let root = Principal::root();
    let closed = vfs.lookup(&root, InodeId::ROOT, b"closed").unwrap().ino;
    let name = format!("anna-{last}");
    let space = vfs.lookup(&root, closed, name.as_bytes()).unwrap().ino;
    for inside in [&b"files"[..], b"streams"] {
        vfs.rmdir(&root, space, inside).unwrap();
    }
    vfs.rmdir(&root, closed, name.as_bytes()).unwrap();
    drop((vfs, spaces));
    stack.close().unwrap();

    let stack = NfsStack::open(&config(dir.path(), "")).unwrap();
    let spaces = stack.spaces().unwrap();
    assert!(listed(&spaces).is_empty());
    let next = spaces.create("anna", GIB, false).unwrap().space;
    assert_eq!(next.id, last + 1);
    assert_eq!(next.space_used.0, 0);
    drop(spaces);
    stack.close().unwrap();
}

#[test]
fn closings_from_the_network_are_slow() {
    let dir = tempfile::tempdir().unwrap();
    let stack = NfsStack::open(&config(dir.path(), "")).unwrap();
    let spaces = stack.spaces().unwrap();
    spaces.create("anna", GIB, false).unwrap();
    for _ in 0..5 {
        spaces.close("anna", None, true).unwrap();
        spaces.open("anna", None).unwrap();
    }
    assert_eq!(code(spaces.close("anna", None, true)), "too_many_closings");
    assert_eq!(listed(&spaces), [("anna".to_owned(), FIRST, true)]);
    // Neither does a lowered limit go around that; a higher one is no harm.
    assert_eq!(
        code(spaces.limit("anna", None, GIB / 2, true)),
        "too_many_closings"
    );
    assert!(spaces.limit("anna", None, 2 * GIB, true).unwrap().changed);
    // On the file server it always works.
    assert!(spaces.close("anna", None, false).unwrap().changed);
    drop(spaces);
    stack.close().unwrap();
}

#[test]
fn a_limit_from_the_network_leaves_room_to_write() {
    let dir = tempfile::tempdir().unwrap();
    let stack = NfsStack::open(&config(dir.path(), "")).unwrap();
    let spaces = stack.spaces().unwrap();
    let id = spaces.create("anna", GIB, false).unwrap().space.id;
    let vfs = Arc::clone(stack.dataset("people").unwrap().vfs().unwrap());
    let anna = Principal::new(id, id, &[]).unwrap();
    let root = Principal::root();
    let mut dir_ino = InodeId::ROOT;
    for name in [&b"open"[..], b"anna", b"files"] {
        dir_ino = vfs.lookup(&root, dir_ino, name).unwrap().ino;
    }
    let file = vfs.create(&anna, dir_ino, b"film", 0o600).unwrap().ino;
    let size = SetAttr {
        size: Some(3 << 20),
        ..SetAttr::default()
    };
    vfs.setattr(&anna, file, size).unwrap();

    assert_eq!(
        code(spaces.limit("anna", Some(id), 2 << 20, true)),
        "in_use"
    );
    assert_eq!(spaces.list().unwrap().spaces[0].space_limit.0, GIB);
    for n in 0..5 {
        let size = GIB - (n + 1) * (1 << 20);
        assert!(spaces.limit("anna", Some(id), size, true).unwrap().changed);
    }
    assert_eq!(
        code(spaces.limit("anna", Some(id), 4 << 20, true)),
        "too_many_closings"
    );
    assert_eq!(
        code(spaces.close("anna", Some(id), true)),
        "too_many_closings"
    );
    // Root may do both.
    let small = spaces
        .limit("anna", Some(id), 2 << 20, false)
        .unwrap()
        .space;
    assert!(small.space_used > small.space_limit);
    drop((vfs, spaces));
    stack.close().unwrap();
}

#[test]
fn a_dataset_with_something_else_in_it_is_left_alone() {
    let dir = tempfile::tempdir().unwrap();
    let mut plain = config(dir.path(), "");
    plain.spaces = None;
    let stack = NfsStack::open(&plain).unwrap();
    assert!(stack.spaces().is_none());
    let vfs = Arc::clone(stack.dataset("people").unwrap().vfs().unwrap());
    let root = Principal::root();
    vfs.mkdir(&root, InodeId::ROOT, b"photos", 0o755).unwrap();
    let before = vfs.getattr(InodeId::ROOT).unwrap();
    drop(vfs);
    stack.close().unwrap();

    // The server starts and says why there are no spaces.
    let stack = NfsStack::open(&config(dir.path(), "")).unwrap();
    let spaces = stack.spaces().unwrap();
    assert_eq!(code(spaces.create("anna", GIB, false)), "spaces_unclear");
    let vfs = Arc::clone(stack.dataset("people").unwrap().vfs().unwrap());
    let after = vfs.getattr(InodeId::ROOT).unwrap();
    assert_eq!((after.size, after.mode), (before.size, before.mode));

    // It goes on by itself once that is gone, without a restart.
    vfs.rmdir(&root, InodeId::ROOT, b"photos").unwrap();
    assert!(spaces.create("anna", GIB, false).unwrap().changed);

    // An owner that somebody changed: nothing is guessed.
    let open = vfs.lookup(&root, InodeId::ROOT, b"open").unwrap().ino;
    let anna = vfs.lookup(&root, open, b"anna").unwrap().ino;
    let set = SetAttr {
        gid: Some(1000),
        ..SetAttr::default()
    };
    vfs.setattr(&root, anna, set).unwrap();
    assert_eq!(code(spaces.create("bruno", GIB, false)), "spaces_unclear");
    drop((vfs, spaces));
    stack.close().unwrap();
}

/// The dataset of a server that dies: after `left` changes nothing more reaches it.
struct Dying {
    real: Arc<dyn Dataset>,
    left: AtomicUsize,
}

impl Dying {
    fn step(&self) -> Result<()> {
        let left = self.left.load(Ordering::SeqCst);
        if left == 0 {
            return Err(Error::new(ErrorKind::Io, "dead"));
        }
        self.left.store(left - 1, Ordering::SeqCst);
        Ok(())
    }
}

fn unused<T>() -> Result<T> {
    Err(Error::new(ErrorKind::Unsupported, "not used for spaces"))
}

impl Dataset for Dying {
    fn id(&self) -> DatasetId {
        self.real.id()
    }
    fn resolve(&self, components: &[String]) -> Result<Resolved> {
        self.real.resolve(components)
    }
    fn epoch(&self) -> u64 {
        self.real.epoch()
    }
    fn getattr(&self, ino: InodeId) -> Result<Attr> {
        self.real.getattr(ino)
    }
    fn lookup(&self, p: &Principal, dir: InodeId, name: &[u8]) -> Result<Attr> {
        self.real.lookup(p, dir, name)
    }
    fn readdir(
        &self,
        p: &Principal,
        dir: InodeId,
        cookie: u64,
        verifier: u64,
        limit: u32,
    ) -> Result<DirPage> {
        self.real.readdir(p, dir, cookie, verifier, limit)
    }
    fn mkdir(&self, p: &Principal, dir: InodeId, name: &[u8], mode: u32) -> Result<Attr> {
        self.step()?;
        self.real.mkdir(p, dir, name, mode)
    }
    fn setattr(
        &self,
        p: &Principal,
        ino: InodeId,
        set: SetAttr,
        flags: AccessFlags,
    ) -> Result<Attr> {
        self.step()?;
        self.real.setattr(p, ino, set, flags)
    }
    fn rmdir(&self, p: &Principal, dir: InodeId, name: &[u8]) -> Result<Gone> {
        self.step()?;
        self.real.rmdir(p, dir, name)
    }
    fn rename(
        &self,
        p: &Principal,
        sdir: InodeId,
        sname: &[u8],
        ddir: InodeId,
        dname: &[u8],
    ) -> Result<Option<Moved>> {
        self.step()?;
        self.real.rename(p, sdir, sname, ddir, dname)
    }
    fn sync(&self) -> Result<()> {
        self.step()?;
        self.real.sync()
    }
    fn access(&self, _: &Principal, _: InodeId, _: AccessMask) -> Result<AccessMask> {
        unused()
    }
    fn create(&self, _: &Principal, _: InodeId, _: &[u8], _: u32) -> Result<Attr> {
        unused()
    }
    fn create_exclusive(
        &self,
        _: &Principal,
        _: InodeId,
        _: &[u8],
        _: u32,
        _: [u8; CREATE_VERIFIER_LEN],
    ) -> Result<(Attr, bool)> {
        unused()
    }
    fn symlink(&self, _: &Principal, _: InodeId, _: &[u8], _: &[u8]) -> Result<Attr> {
        unused()
    }
    fn readlink(&self, _: InodeId) -> Result<Vec<u8>> {
        unused()
    }
    fn link(&self, _: &Principal, _: InodeId, _: InodeId, _: &[u8]) -> Result<Attr> {
        unused()
    }
    fn read(&self, _: &Principal, _: InodeId, _: u64, _: u32, _: AccessFlags) -> Result<Vec<u8>> {
        unused()
    }
    fn write(
        &self,
        _: &Principal,
        _: InodeId,
        _: u64,
        _: &[u8],
        _: Durability,
        _: AccessFlags,
    ) -> Result<WriteReply> {
        unused()
    }
    fn unlink(&self, _: &Principal, _: InodeId, _: &[u8]) -> Result<Gone> {
        unused()
    }
    fn statfs(&self) -> Result<StatFs> {
        self.real.statfs()
    }
    fn pathconf(&self) -> PathConf {
        self.real.pathconf()
    }
    fn limits(&self) -> Limits {
        self.real.limits()
    }
}

/// Also: never reading, writing or deleting a file, because [`Dying`] cannot.
#[test]
fn a_server_that_dies_at_any_step_leaves_a_whole_space_or_none() {
    let dir = tempfile::tempdir().unwrap();
    let config = config(dir.path(), "");
    let settings = config.spaces.clone().unwrap();
    let mut plain = config;
    plain.spaces = None;
    let stack = NfsStack::open(&plain).unwrap();
    let people = stack.dataset("people").unwrap();
    // A server that starts on the dataset as it is, and what it offers.
    let start = |steps: usize| {
        let mut keys = HandleRegistry::new();
        keys.insert(people.id(), people.keys());
        let table = ExportTable::new(Vec::new(), Arc::new(keys)).unwrap();
        let exports = Arc::new(SharedExports::new(table));
        let dataset: Arc<dyn Dataset> = Arc::new(Dying {
            real: people.dataset(),
            left: AtomicUsize::new(steps),
        });
        let spaces = Spaces::new(&settings, &dataset, people.admin(), &exports);
        (spaces, exports, dataset)
    };

    let mut highest = 0;
    let mut died = 0;
    for steps in 0.. {
        let (dying, _exports, _dataset) = start(steps);
        let made = dying.create("anna", GIB, false).is_ok();
        died += usize::from(!made);

        let (spaces, exports, _dataset) = start(usize::MAX);
        let there = listed(&spaces);
        assert!(
            there.len() <= 1 && (!made || there.len() == 1),
            "{steps}: {there:?}"
        );
        let anna = spaces.create("anna", GIB, false).unwrap();
        assert_eq!(anna.changed, there.is_empty(), "{steps}");
        assert!(exports.offers(anna.space.export.as_deref().unwrap()));
        // It is whole, and nobody had its id before.
        assert!(anna.space.id > highest, "{steps}");
        assert_eq!((anna.space.files_used, anna.space.space_limit.0), (2, GIB));
        highest = anna.space.id;

        // The same for closing and opening.
        for (steps, open) in [0, 1, 2].into_iter().flat_map(|s| [(s, false), (s, true)]) {
            let (dying, _exports, _dataset) = start(steps);
            let change = |spaces: &Spaces| {
                if open {
                    spaces.open("anna", Some(highest))
                } else {
                    spaces.close("anna", Some(highest), false)
                }
            };
            let _ = change(&dying);
            let (spaces, exports, _dataset) = start(usize::MAX);
            assert_eq!(listed(&spaces).len(), 1);
            change(&spaces).unwrap();
            assert_eq!(listed(&spaces), [("anna".to_owned(), highest, open)]);
            assert_eq!(exports.offers(&format!("space-{highest}")), open);
        }

        // Away with it, for the next round.
        let vfs = people.vfs().unwrap();
        let root = Principal::root();
        let open = vfs.lookup(&root, InodeId::ROOT, b"open").unwrap().ino;
        let space = vfs.lookup(&root, open, b"anna").unwrap().ino;
        for inside in [&b"files"[..], b"streams"] {
            vfs.rmdir(&root, space, inside).unwrap();
        }
        vfs.rmdir(&root, open, b"anna").unwrap();
        if made {
            break;
        }
    }
    assert!(died > 8, "{died}");
    stack.close().unwrap();
}
