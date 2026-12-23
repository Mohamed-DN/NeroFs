// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Mohamed-DN and NeroFS contributors
// Additional permission under AGPL-3.0 section 7: NeroFS Plugin Exception 1.0 (LICENSE-EXCEPTION.md)

//! The purge against a model that keeps a full copy of every snapshot. The first byte of an inode row
//! is the domain of the inode here.

use std::collections::BTreeMap;

use nerofs_core::rand::{Rng, SeededRng};

use super::*;
use crate::cow::{CowTxn, SnapRead};
use crate::engine::{Commit, MetadataEngine};
use crate::mem::MemEngine;
use crate::snapshot::{PREFIX_PRESERVED, SnapshotState};

type Rows = BTreeMap<Vec<u8>, Vec<u8>>;

const PLAIN: u8 = 1;
const ERASED: u8 = 2;
const OTHER: u8 = 3;
/// The root directory of the erased domain. It is a plain one from time to time.
const ROOT: u64 = 1;

fn is_erased(_: u64, raw: &[u8]) -> Result<bool> {
    Ok(raw.first() == Some(&ERASED))
}

fn key(prefix: u8, ino: u64, tail: u8) -> Vec<u8> {
    let mut k = inode_key(InodeId::new(ino).unwrap());
    if let Some(first) = k.first_mut() {
        *first = prefix;
    }
    if prefix != PREFIX_INODE {
        k.push(tail);
    }
    k
}

struct World {
    engine: MemEngine,
    set: SnapshotSet,
    live: Rows,
    snaps: BTreeMap<u64, Rows>,
    domains: BTreeMap<u64, u8>,
    next: u64,
    lsn: u64,
    rng: SeededRng,
}

impl World {
    fn new(seed: u64) -> Self {
        let mut world = Self {
            engine: MemEngine::new(),
            set: SnapshotSet::default(),
            live: Rows::new(),
            snaps: BTreeMap::new(),
            domains: BTreeMap::from([(ROOT, PLAIN)]),
            next: 2,
            lsn: 0,
            rng: SeededRng::new(seed),
        };
        world.put(&key(PREFIX_INODE, ROOT, 0), &[PLAIN]);
        world
    }

    fn below(&mut self, n: u64) -> u64 {
        self.rng.next_u64().unwrap() % n
    }

    fn change(&mut self, k: &[u8], v: Option<&[u8]>) {
        let mut w = CowTxn::new(self.engine.write().unwrap(), self.set.clone());
        match v {
            Some(v) => {
                w.put(k, v).unwrap();
                self.live.insert(k.to_vec(), v.to_vec());
            }
            None => {
                w.delete(k).unwrap();
                self.live.remove(k);
            }
        }
        w.commit(Commit::Lazy).unwrap();
    }

    fn put(&mut self, k: &[u8], v: &[u8]) {
        self.change(k, Some(v));
    }

    fn create(&mut self, domain: u8) {
        let ino = self.next;
        self.next += 1;
        self.domains.insert(ino, domain);
        self.put(&key(PREFIX_INODE, ino, 0), &[domain, 0]);
    }

    fn snapshot(&mut self) {
        self.lsn += 1;
        let mut epochs = self.set.epochs().to_vec();
        epochs.push(SnapshotEpoch {
            id: self.lsn,
            alloc_next: self.next,
            state: SnapshotState::Live,
        });
        self.set = SnapshotSet::new(epochs).unwrap();
        self.snaps.insert(self.lsn, self.live.clone());
    }

    /// Changes a row of `ino`, which exists.
    fn touch(&mut self, ino: u64) {
        let prefix = PROTECTED_PREFIXES[usize::try_from(self.below(8)).unwrap()];
        let tail = u8::try_from(self.below(3)).unwrap();
        let k = key(prefix, ino, tail);
        if prefix != PREFIX_INODE && self.below(3) == 0 {
            self.change(&k, None);
        } else {
            let [a, b, ..] = self.rng.next_u64().unwrap().to_be_bytes();
            self.put(&k, &[self.domains[&ino], a, b]);
        }
    }

    fn step(&mut self, erased_too: bool) {
        match self.below(20) {
            0..=2 => {
                let domain = [PLAIN, OTHER, ERASED][usize::try_from(self.below(3)).unwrap()];
                if erased_too || domain != ERASED {
                    self.create(domain);
                }
            }
            3 | 4 => self.snapshot(),
            5 if self.snaps.len() > 1 => {
                let at = usize::try_from(self.below(self.snaps.len() as u64)).unwrap();
                let id = *self.snaps.keys().nth(at).unwrap();
                self.snaps.remove(&id);
                let mut epochs = self.set.epochs().to_vec();
                for e in epochs.iter_mut().filter(|e| e.id == id) {
                    e.state = SnapshotState::Deleting;
                }
                self.set = SnapshotSet::new(epochs).unwrap();
                // Often left for later, so that the purge meets rows of a deleted snapshot.
                // Between two steps of a purge nothing may be cleaned up.
                if self.below(2) == 0 && erased_too {
                    self.clean(id);
                }
            }
            6 if erased_too => {
                let domain = if self.domains[&ROOT] == PLAIN {
                    ERASED
                } else {
                    PLAIN
                };
                self.domains.insert(ROOT, domain);
                self.put(&key(PREFIX_INODE, ROOT, 0), &[domain, 1]);
            }
            7 => {
                let ino = 2 + self.below(self.next);
                if self
                    .domains
                    .get(&ino)
                    .is_some_and(|d| erased_too || *d != ERASED)
                {
                    let rows = self.live.keys().filter(|k| inode_of(k).unwrap() == ino);
                    for k in rows.cloned().collect::<Vec<_>>() {
                        self.change(&k, None);
                    }
                }
            }
            _ => {
                let ino = 1 + self.below(self.next);
                let there = self.live.contains_key(&key(PREFIX_INODE, ino, 0));
                if there && (erased_too || self.domains[&ino] != ERASED) {
                    self.touch(ino);
                }
            }
        }
    }

    fn clean(&mut self, id: u64) {
        let mut w = CowTxn::new(self.engine.write().unwrap(), self.set.clone());
        while !w.cleanup(id, 100).unwrap().finished {}
        self.set = w.snapshots().clone();
        w.commit(Commit::Lazy).unwrap();
    }

    fn find(&self) -> Purge {
        let r = self.engine.read().unwrap();
        let roots = BTreeSet::from([ROOT]);
        Purge::find(&r, &self.set, &roots, false, is_erased).unwrap()
    }

    fn purge_step(&self, purge: &mut Purge, limit: StepLimit) -> bool {
        let mut w = self.engine.write().unwrap();
        let done = purge.step(&mut w, &self.set, limit, is_erased).unwrap();
        w.commit(Commit::Lazy).unwrap();
        done
    }

    /// Takes the erased inodes out of every copy of the model.
    fn expect_purged(&mut self) {
        for rows in self.snaps.values_mut().chain([&mut self.live]) {
            let gone = |k: &[u8]| {
                let ino = inode_of(k).unwrap();
                rows.get(&key(PREFIX_INODE, ino, 0))
                    .is_some_and(|raw| is_erased(ino, raw).unwrap())
            };
            let keep = rows.iter().filter(|(k, _)| !gone(k));
            *rows = keep.map(|(k, v)| (k.clone(), v.clone())).collect();
        }
    }

    fn check(&self) {
        let r = self.engine.read().unwrap();
        let protected = |r: &dyn Fn(u8) -> Vec<(Vec<u8>, Vec<u8>)>| -> Rows {
            PROTECTED_PREFIXES.into_iter().flat_map(r).collect()
        };
        let range = |p: u8| (vec![p], vec![p + 1]);
        let live = protected(&|p| {
            let (s, e) = range(p);
            r.range(Bound::Included(&s), Bound::Excluded(&e), usize::MAX)
                .unwrap()
        });
        assert_eq!(live, self.live);
        for (id, expected) in &self.snaps {
            let view = SnapRead::new(&r, &self.set, *id).unwrap();
            let rows = protected(&|p| {
                let (s, e) = range(p);
                view.range(Bound::Included(&s), Bound::Excluded(&e), usize::MAX)
                    .unwrap()
            });
            assert_eq!(&rows, expected, "snapshot {id}");
        }
    }

    /// Every stored row of an inode that is not visible as anything but erased is gone.
    fn check_nothing_left(&self) {
        let r = self.engine.read().unwrap();
        let end = [PREFIX_PRESERVED + 1];
        let rows = r.range(
            Bound::Included(&[PREFIX_PRESERVED][..]),
            Bound::Excluded(&end[..]),
            usize::MAX,
        );
        for (k, raw) in rows.unwrap() {
            let ino = inode_of(parse_preserved_key(&k).unwrap().1).unwrap();
            assert!(
                ino == ROOT || self.domains[&ino] != ERASED,
                "row of file {ino} left"
            );
            // Other rows of the root may show in a plain view although they are older.
            if parse_preserved_key(&k).unwrap().1.first() == Some(&PREFIX_INODE) {
                let value = decode_preserved(&raw).unwrap();
                assert_ne!(value.and_then(<[u8]>::first), Some(&ERASED));
            }
        }
        assert!(self.find().is_empty());
    }
}

#[test]
fn a_purge_equals_the_model() {
    let (mut root_kept, mut root_gone, mut restarts, mut deleting) = (0, 0, 0, 0);
    for seed in 0..600 {
        let mut world = World::new(0x9_0A6E_0000 + seed);
        for _ in 0..80 {
            world.step(true);
        }
        world.check();
        let waiting = |e: &&SnapshotEpoch| e.state == SnapshotState::Deleting;
        deleting += world.set.epochs().iter().filter(waiting).count();
        let limit = StepLimit {
            rows: usize::try_from(1 + world.below(6)).unwrap(),
            ..StepLimit::from(1)
        };
        world.expect_purged();
        let mut purge = world.find();
        // Snapshots, and changes outside the domain, go on. So may a crash: then it starts over.
        let mut disturbed = 0;
        while !world.purge_step(&mut purge, limit) {
            disturbed += 1;
            if disturbed > 40 {
                continue;
            }
            match world.below(8) {
                0 => {
                    restarts += 1;
                    purge = world.find();
                }
                1 if world.live.contains_key(&key(PREFIX_INODE, ROOT, 0)) || seed % 2 == 0 => {
                    for _ in 0..3 {
                        world.step(false);
                    }
                }
                _ => {}
            }
        }
        world.check();
        world.check_nothing_left();
        let shows_root = |rows: &Rows| rows.contains_key(&key(PREFIX_INODE, ROOT, 0));
        root_kept += usize::from(world.snaps.values().any(shows_root));
        root_gone += usize::from(!shows_root(&world.live));
        // The snapshots can still be deleted, and nothing stays behind.
        for id in world.set.epochs().iter().map(|e| e.id).collect::<Vec<_>>() {
            let mut epochs = world.set.epochs().to_vec();
            for e in epochs.iter_mut().filter(|e| e.id == id) {
                e.state = SnapshotState::Deleting;
            }
            world.set = SnapshotSet::new(epochs).unwrap();
            world.snaps.remove(&id);
            world.clean(id);
            world.check();
        }
    }
    println!(
        "{root_kept} roots kept somewhere, {root_gone} gone live, {restarts} restarts, {deleting} deleted snapshots"
    );
    assert!(root_kept > 50 && root_gone > 50 && restarts > 50 && deleting > 50);
}

#[test]
fn the_pieces_of_a_manifest_go_together() {
    let mut world = World::new(1);
    world.create(ERASED);
    for piece in 0..9 {
        world.put(&key(PREFIX_MANIFEST, 2, piece), &[ERASED]);
    }
    world.snapshot();
    for piece in 0..9 {
        world.put(&key(PREFIX_MANIFEST, 2, piece), &[ERASED, 1]);
    }
    let mut purge = world.find();
    let count = |start: Vec<u8>, end: Vec<u8>| {
        let r = world.engine.read().unwrap();
        r.range(Bound::Included(&start), Bound::Excluded(&end), 99)
            .unwrap()
            .len()
    };
    loop {
        let done = world.purge_step(&mut purge, StepLimit::from(1));
        for rows in [
            count(vec![PREFIX_MANIFEST], vec![PREFIX_MANIFEST + 1]),
            count(
                preserved_key(1, &[PREFIX_MANIFEST]),
                preserved_key(1, &[PREFIX_MANIFEST + 1]),
            ),
        ] {
            assert!(rows == 0 || rows == 9, "{rows} pieces left");
        }
        if done {
            break;
        }
    }
    world.check_nothing_left();
}

#[test]
fn a_file_in_two_domains_stops_the_purge() {
    let mut world = World::new(1);
    world.create(ERASED);
    world.snapshot();
    world.put(&key(PREFIX_INODE, 2, 0), &[PLAIN]);
    let r = world.engine.read().unwrap();
    let found = Purge::find(&r, &world.set, &BTreeSet::new(), false, is_erased);
    assert_eq!(found.unwrap_err().kind(), ErrorKind::Corrupt);
}

#[test]
fn strays_are_rows_without_any_inode_row() {
    let mut world = World::new(1);
    world.create(PLAIN);
    world.create(PLAIN);
    world.put(&key(PREFIX_MANIFEST, 2, 0), &[PLAIN]);
    world.snapshot();
    // Only a snapshot still knows file 2, and nothing knows file 9.
    world.change(&key(PREFIX_INODE, 2, 0), None);
    world.put(&key(b'X', 9, 0), &[ERASED]);
    let r = world.engine.read().unwrap();
    let strays = stray_inodes(&r).unwrap();
    assert_eq!(strays, BTreeSet::from([9]));
    let mut purge = Purge::find(&r, &world.set, &BTreeSet::new(), true, is_erased).unwrap();
    assert!(world.purge_step(&mut purge, StepLimit::from(100)));
    world.live.remove(&key(b'X', 9, 0));
    world.check();
}

/// One readable inode row of a file tells the domain of all its rows. Without any the file stays and is
/// named, and the others go all the same.
#[test]
fn damaged_inode_rows_stop_nothing_else() {
    let is_erased = |ino, raw: &[u8]| match raw.first() {
        Some(&0) => Err(corrupt("damaged")),
        _ => is_erased(ino, raw),
    };
    let mut world = World::new(1);
    // Files 2 to 5: erased with one good row, plain with one, erased without one, and erased.
    for domain in [ERASED, PLAIN, ERASED, ERASED] {
        world.create(domain);
    }
    world.snapshot();
    for ino in 2..=4 {
        world.put(&key(PREFIX_INODE, ino, 0), &[0]);
    }
    let damaged = preserved_key(1, &key(PREFIX_INODE, 4, 0));
    let mut w = world.engine.write().unwrap();
    w.put(&damaged, &encode_preserved(Some(&[0]))).unwrap();
    w.commit(Commit::Lazy).unwrap();
    let find = || {
        let r = world.engine.read().unwrap();
        Purge::find(&r, &world.set, &BTreeSet::from([ROOT]), false, is_erased).unwrap()
    };
    let mut purge = find();
    let files: Vec<u64> = purge.files().map(InodeId::get).collect();
    assert_eq!(files, [2, 5]);
    assert_eq!(*purge.unreadable(), BTreeSet::from([4]));
    let mut w = world.engine.write().unwrap();
    let limit = StepLimit::from(100);
    assert!(purge.step(&mut w, &world.set, limit, is_erased).unwrap());
    w.commit(Commit::Lazy).unwrap();
    let again = find();
    assert!(again.is_empty());
    assert_eq!(*again.unreadable(), BTreeSet::from([4]));
    let r = world.engine.read().unwrap();
    for (ino, there) in [(2, false), (3, true), (4, true), (5, false)] {
        let row = r.get(&key(PREFIX_INODE, ino, 0)).unwrap();
        assert_eq!(row.is_some(), there, "file {ino}");
    }
}

/// Counts what a transaction reads.
struct Counting<W> {
    inner: W,
    reads: std::cell::Cell<usize>,
}

impl<W: ReadTxn> ReadTxn for Counting<W> {
    fn applied_lsn(&self) -> Result<nerofs_core::id::Lsn> {
        self.inner.applied_lsn()
    }

    fn get(&self, key: &[u8]) -> Result<Option<Vec<u8>>> {
        self.reads.set(self.reads.get() + 1);
        self.inner.get(key)
    }

    fn range(
        &self,
        start: Bound<&[u8]>,
        end: Bound<&[u8]>,
        limit: usize,
    ) -> Result<Vec<crate::engine::Entry>> {
        let rows = self.inner.range(start, end, limit)?;
        self.reads.set(self.reads.get() + 1 + rows.len());
        Ok(rows)
    }
}

impl<W: WriteTxn> WriteTxn for Counting<W> {
    fn put(&mut self, key: &[u8], value: &[u8]) -> Result<()> {
        self.inner.put(key, value)
    }

    fn delete(&mut self, key: &[u8]) -> Result<()> {
        self.inner.delete(key)
    }

    fn set_applied_lsn(&mut self, lsn: nerofs_core::id::Lsn) -> Result<()> {
        self.inner.set_applied_lsn(lsn)
    }

    fn commit(self, mode: Commit) -> Result<()> {
        self.inner.commit(mode)
    }
}

/// Writers wait for a step, so it must not read much more than its limit allows, whatever there is.
#[test]
fn a_step_reads_only_so_much() {
    const ROWS: usize = 16;
    // Many rows of others and few files; many files with few rows; one large root directory; files
    // without entries between directories of others that have some, so that no jump saves much.
    for (others, files, entries) in [(3000, 1, 0), (10, 1500, 0), (10, 1, 2500), (900, 900, 0)] {
        let mut world = World::new(1);
        world.create(ERASED);
        let mixed = others == files;
        for _ in 0..others {
            if mixed {
                world.create(ERASED);
                let row = key(crate::schema::PREFIX_DIRENT, world.next, 0);
                world.create(PLAIN);
                world.put(&row, &[1]);
            } else {
                world.create(PLAIN);
            }
        }
        for _ in 0..if mixed { 0 } else { files } {
            world.create(ERASED);
        }
        world.put(&key(PREFIX_INODE, ROOT, 0), &[ERASED]);
        let entry = |i: usize| {
            let mut k = key(crate::schema::PREFIX_DIRENT, ROOT, 0);
            k.extend_from_slice(&i.to_be_bytes());
            k
        };
        (0..entries).for_each(|i| world.put(&entry(i), &[1]));
        world.snapshot();
        for ino in 1..world.next {
            let domain = world.domains[&ino];
            world.put(&key(PREFIX_INODE, ino, 0), &[domain, 9]);
        }
        world.put(&key(PREFIX_INODE, ROOT, 0), &[ERASED]);
        let mut purge = world.find();
        let (mut steps, mut most) = (0, 0);
        loop {
            let mut w = Counting {
                inner: world.engine.write().unwrap(),
                reads: std::cell::Cell::new(0),
            };
            let limit = StepLimit::from(ROWS);
            let done = purge.step(&mut w, &world.set, limit, is_erased).unwrap();
            steps += 1;
            most = most.max(w.reads.get());
            w.commit(Commit::Lazy).unwrap();
            if done {
                break;
            }
        }
        println!("{others} others, {files} files, {entries} entries: {steps} steps, {most} reads");
        // Beyond the allowance a step ends the page that it has begun.
        assert!(most <= ROWS * LOOKS_PER_ROW + PAGE_ROWS + ROOT_KEYS * 8);
        assert!(world.find().is_empty());
    }
}
