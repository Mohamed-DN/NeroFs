// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Mohamed-DN and NeroFS contributors
// Additional permission under AGPL-3.0 section 7: NeroFS Plugin Exception 1.0 (LICENSE-EXCEPTION.md)

//! Tests of the snapshot rules against a model that keeps a full copy of every snapshot.

use std::collections::BTreeMap;

use nerofs_core::id::DomainId;
use nerofs_core::rand::{Rng, SeededRng};
use nerofs_core::time::Timestamp;

use super::*;
use crate::engine::MetadataEngine;
use crate::mem::MemEngine;
use crate::profile::SemanticProfile;
use crate::redb_engine;
use crate::schema::{PREFIX_FORMAT, PREFIX_MANIFEST};
use crate::snapshot::{HoldMode, SnapshotGlobal, snapshot_domain_key, snapshot_global_key};

type Rows = BTreeMap<Vec<u8>, Vec<u8>>;

const SEQUENCES: u64 = 400;
const REDB_SEQUENCES: u64 = 10;
const STEPS: usize = 60;

fn record(id: u64, alloc_next: u64, state: SnapshotState) -> Vec<u8> {
    SnapshotRecord {
        state,
        origin: crate::snapshot::SnapshotOrigin::Manual,
        keep_until: None,
        snapshot_id: id,
        alloc_next,
        created: Timestamp::new(1, 0).unwrap(),
        hold_mode: HoldMode::None,
        hold_until: None,
        profile: SemanticProfile::Posix,
        sealed: None,
        name: format!("s{id}"),
    }
    .encode()
    .unwrap()
}

fn load<R: ReadTxn>(r: &R) -> SnapshotSet {
    SnapshotSet::load(r, |_, raw| Ok(raw)).unwrap()
}

fn key(prefix: u8, ino: u64, tail: &[u8]) -> Vec<u8> {
    let mut k = vec![prefix];
    k.extend_from_slice(&ino.to_be_bytes());
    k.extend_from_slice(tail);
    k
}

fn protected_rows<R: ReadTxn>(r: &R) -> Rows {
    let mut out = Rows::new();
    for prefix in PROTECTED_PREFIXES {
        let rows = r
            .range(
                Bound::Included(&[prefix][..]),
                Bound::Excluded(&[prefix + 1][..]),
                usize::MAX,
            )
            .unwrap();
        out.extend(rows);
    }
    out
}

fn count_prefix<R: ReadTxn>(r: &R, prefix: u8) -> usize {
    r.range(
        Bound::Included(&[prefix][..]),
        Bound::Excluded(&[prefix + 1][..]),
        usize::MAX,
    )
    .unwrap()
    .len()
}

/// The engine under test beside the model.
struct Harness<E = MemEngine> {
    engine: E,
    rng: SeededRng,
    live: Rows,
    snaps: BTreeMap<u64, Rows>,
    next_ino: u64,
    lsn: u64,
}

impl Harness {
    fn new(seed: u64) -> Self {
        Self::on(MemEngine::new(), seed)
    }
}

impl<E: MetadataEngine> Harness<E> {
    fn on(engine: E, seed: u64) -> Self {
        Self {
            engine,
            rng: SeededRng::new(seed),
            live: Rows::new(),
            snaps: BTreeMap::new(),
            next_ino: 2,
            lsn: 0,
        }
    }

    fn below(&mut self, n: usize) -> usize {
        let n = u64::try_from(n).unwrap();
        usize::try_from(self.rng.next_u64().unwrap() % n).unwrap()
    }

    fn pick_snapshot(&mut self) -> Option<u64> {
        if self.snaps.is_empty() {
            return None;
        }
        let i = self.below(self.snaps.len());
        self.snaps.keys().nth(i).copied()
    }

    fn write(&mut self) {
        let ino = if self.below(4) == 0 {
            self.next_ino += 1;
            self.next_ino - 1
        } else {
            1 + u64::try_from(self.below(usize::try_from(self.next_ino - 1).unwrap())).unwrap()
        };
        let prefix = PROTECTED_PREFIXES[self.below(PROTECTED_PREFIXES.len())];
        let k = key(prefix, ino, [&b""[..], b"a", b"ab"][self.below(3)]);
        let remove = self.below(10) < 3;
        let w = self.engine.write().unwrap();
        let set = load(&w);
        let mut w = CowTxn::new(w, set);
        if remove {
            w.delete(&k).unwrap();
            self.live.remove(&k);
        } else {
            let v = self.rng.next_u64().unwrap().to_be_bytes();
            w.put(&k, &v).unwrap();
            self.live.insert(k, v.to_vec());
        }
        w.commit(Commit::Lazy).unwrap();
    }

    fn create(&mut self) {
        self.lsn += 1;
        let mut w = self.engine.write().unwrap();
        w.put(
            &snapshot_key(self.lsn),
            &record(self.lsn, self.next_ino, SnapshotState::Live),
        )
        .unwrap();
        w.commit(Commit::Checkpoint).unwrap();
        self.snaps.insert(self.lsn, self.live.clone());
    }

    fn delete(&mut self, id: u64) {
        let mut w = self.engine.write().unwrap();
        let alloc_next = load(&w).get(id).unwrap().alloc_next;
        w.put(
            &snapshot_key(id),
            &record(id, alloc_next, SnapshotState::Deleting),
        )
        .unwrap();
        w.commit(Commit::Checkpoint).unwrap();
        self.snaps.remove(&id);
    }

    /// One cleanup step of a random deleted snapshot; false if there is none.
    fn clean(&mut self, max_rows: usize) -> bool {
        let ids: Vec<u64> = load(&self.engine.read().unwrap())
            .epochs()
            .iter()
            .filter(|e| e.state == SnapshotState::Deleting)
            .map(|e| e.id)
            .collect();
        if ids.is_empty() {
            return false;
        }
        let id = ids[self.below(ids.len())];
        let mut limit = StepLimit::from(max_rows);
        if self.below(3) == 0 {
            limit.largest_move = self.below(12);
        }
        let w = self.engine.write().unwrap();
        let set = load(&w);
        let mut w = CowTxn::new(w, set);
        let step = w.cleanup(id, limit).unwrap();
        assert_eq!(step.finished, w.snapshots().get(id).is_none());
        assert!(!step.finished || step.too_large == 0);
        w.commit(Commit::Lazy).unwrap();
        true
    }

    /// Bytes of all rows.
    fn size(&self) -> u64 {
        let r = self.engine.read().unwrap();
        let rows = r
            .range(Bound::Unbounded, Bound::Unbounded, usize::MAX)
            .unwrap();
        rows.iter().map(|(k, v)| (k.len() + v.len()) as u64).sum()
    }

    fn restore(&mut self, id: u64) {
        let growth = {
            let r = self.engine.read().unwrap();
            let set = load(&r);
            let growth = restore_growth(&r, &set, id, false).unwrap().total();
            assert!(restore_growth(&r, &set, id, true).unwrap().total() >= growth);
            growth
        };
        let before = self.size();
        let mut cursor = RestoreCursor::default();
        loop {
            let max_rows = 1 + self.below(5);
            let w = self.engine.write().unwrap();
            let set = load(&w);
            let mut w = CowTxn::new(w, set);
            cursor = restore_step(&mut w, id, &cursor, max_rows).unwrap();
            w.commit(Commit::Lazy).unwrap();
            self.check_views();
            assert!(self.size() <= before + growth, "more than {growth} added");
            if cursor == RestoreCursor::Done {
                break;
            }
            match self.below(6) {
                // An interrupted restore starts again.
                0 => cursor = RestoreCursor::default(),
                1 => {
                    self.clean(2);
                }
                _ => {}
            }
        }
        self.live = self.snaps[&id].clone();
    }

    fn check_views(&mut self) {
        let limit = 1 + self.below(4);
        let r = self.engine.read().unwrap();
        let set = load(&r);
        assert_eq!(set.live_count(), self.snaps.len());
        // No epoch keeps rows of inodes that did not exist yet; nobody could read them.
        for e in set.epochs() {
            for prefix in PROTECTED_PREFIXES {
                let (start, end) = preserved_range(e.id, prefix);
                for (k, _) in r
                    .range(as_slice(&start), as_slice(&end), usize::MAX)
                    .unwrap()
                {
                    let (_, original) = parse_preserved_key(&k).unwrap();
                    assert!(protected_inode(original).unwrap() < e.alloc_next);
                }
            }
        }
        for (id, want) in &self.snaps {
            let view = SnapRead::new(&r, &set, *id).unwrap();
            assert_eq!(&protected_rows(&view), want, "snapshot {id}");
            // The same rows through short pages.
            let mut paged = Rows::new();
            let mut from = Bound::Unbounded;
            loop {
                let page = view
                    .range(as_slice(&from), Bound::Unbounded, limit)
                    .unwrap();
                assert!(page.len() <= limit);
                let Some((last, _)) = page.last() else { break };
                from = Bound::Excluded(last.clone());
                paged.extend(page.into_iter().filter(|(k, _)| is_protected_prefix(k[0])));
            }
            assert_eq!(&paged, want, "snapshot {id}, pages of {limit}");
            for k in self.live.keys().chain(want.keys()) {
                assert_eq!(view.get(k).unwrap().as_ref(), want.get(k));
            }
        }
    }

    fn check(&mut self) {
        assert_eq!(protected_rows(&self.engine.read().unwrap()), self.live);
        self.check_views();
    }
}

#[test]
fn prop_views_restore_and_cleanup_match_the_model() {
    for seed in 0..SEQUENCES {
        run_model_sequence(MemEngine::new(), seed);
    }
}

#[test]
fn prop_views_restore_and_cleanup_match_the_model_on_redb() {
    for seed in 0..REDB_SEQUENCES {
        let dir = tempfile::tempdir().unwrap();
        run_model_sequence(redb_engine::open(dir.path()).unwrap(), seed);
    }
}

fn run_model_sequence<E: MetadataEngine>(engine: E, seed: u64) {
    let mut h = Harness::on(engine, seed);
    for _ in 0..STEPS {
        match h.below(100) {
            0..=59 => h.write(),
            60..=71 => h.create(),
            72..=81 => {
                if let Some(id) = h.pick_snapshot() {
                    h.delete(id);
                }
            }
            82..=94 => {
                let max_rows = 1 + h.below(3);
                h.clean(max_rows);
            }
            _ => {
                if let Some(id) = h.pick_snapshot() {
                    h.restore(id);
                }
            }
        }
        h.check();
    }
    let ids: Vec<u64> = h.snaps.keys().copied().collect();
    for id in ids {
        h.delete(id);
    }
    while h.clean(3) {}
    h.check();
    let r = h.engine.read().unwrap();
    assert_eq!(count_prefix(&r, PREFIX_PRESERVED), 0, "seed {seed}");
    assert_eq!(count_prefix(&r, PREFIX_SNAPSHOT), 0, "seed {seed}");
}

/// A crash may drop any number of lazy commits. The state it leaves must still show every
/// snapshot that was durable, unchanged.
#[test]
fn lost_cleanup_and_restore_steps_keep_every_snapshot() {
    let mut crashed_in_put = 0;
    for seed in 0..100 {
        let mut h = Harness::new(seed);
        for _ in 0..4 {
            for _ in 0..15 {
                h.write();
            }
            h.create();
        }
        for _ in 0..10 {
            h.write();
        }
        // This delete is a checkpoint, so only the lazy steps below can be lost.
        h.delete(3);
        for _ in 0..4 {
            h.clean(2);
        }
        let set = load(&h.engine.read().unwrap());
        let mut cursor = RestoreCursor::default();
        for _ in 0..1 + h.below(12) {
            let mut w = CowTxn::new(h.engine.write().unwrap(), set.clone());
            cursor = restore_step(&mut w, 2, &cursor, 3).unwrap();
            w.commit(Commit::Lazy).unwrap();
        }
        crashed_in_put += usize::from(matches!(cursor, RestoreCursor::Put { .. }));
        h.engine = h.engine.crash(&mut h.rng).unwrap();
        h.check_views();
        h.restore(2);
        while h.clean(3) {}
        h.check();
    }
    assert!(crashed_in_put > 10, "only {crashed_in_put} crashes in Put");
}

/// Cleanup between two restore steps moves a row to an older epoch. It must not land behind the
/// restore cursor (found by review; the opposite epoch order skips the row).
#[test]
fn restore_sees_rows_that_cleanup_moves_between_steps() {
    let mut h = Harness::new(5);
    h.next_ino = 3;
    let (z, a) = (key(b'Z', 1, b""), key(b'A', 1, b""));
    let put = |h: &Harness, k: &[u8], v: &[u8]| {
        let w = h.engine.write().unwrap();
        let set = load(&w);
        let mut w = CowTxn::new(w, set);
        w.put(k, v).unwrap();
        w.commit(Commit::Lazy).unwrap();
    };
    put(&h, &z, b"z0");
    put(&h, &a, b"a0");
    h.create();
    put(&h, &z, b"z1");
    h.create();
    put(&h, &a, b"a1");
    h.delete(2);
    let mut cursor = RestoreCursor::default();
    while cursor != RestoreCursor::Done {
        let w = h.engine.write().unwrap();
        let set = load(&w);
        let mut w = CowTxn::new(w, set);
        cursor = restore_step(&mut w, 1, &cursor, 1).unwrap();
        w.commit(Commit::Lazy).unwrap();
        h.clean(1);
    }
    let r = h.engine.read().unwrap();
    assert_eq!(r.get(&z).unwrap().unwrap(), b"z0");
    assert_eq!(r.get(&a).unwrap().unwrap(), b"a0");
}

/// The dataset-wide row and the per-domain rows sit between the snapshot records; the last
/// possible id has no successor key.
#[test]
fn extra_snapshot_rows_and_the_last_id_are_handled() {
    let engine = MemEngine::new();
    let last = u64::MAX;
    let k = key(b'I', 1, b"");
    let mut w = engine.write().unwrap();
    w.put(&snapshot_global_key(), &SnapshotGlobal::default().encode())
        .unwrap();
    for id in [4, last] {
        w.put(&snapshot_key(id), &record(id, 2, SnapshotState::Live))
            .unwrap();
        for d in [1u8, 2] {
            w.put(
                &snapshot_domain_key(id, DomainId::from_bytes([d; 16])),
                b"root",
            )
            .unwrap();
        }
    }
    w.put(&k, b"old").unwrap();
    let set = load(&w);
    assert_eq!(set.epochs().len(), 2);
    let mut w = CowTxn::new(w, set);
    w.put(&k, b"new").unwrap();
    let set = w.snapshots().clone();
    for id in [4, last] {
        let view = SnapRead::new(&w, &set, id).unwrap();
        assert_eq!(view.get(&k).unwrap().unwrap(), b"old");
        assert_eq!(protected_rows(&view)[&k], b"old");
    }
    let mut cursor = RestoreCursor::default();
    while cursor != RestoreCursor::Done {
        cursor = restore_step(&mut w, last, &cursor, 1).unwrap();
    }
    assert_eq!(w.get(&k).unwrap().unwrap(), b"old");
    for id in [last, 4] {
        w.put(&snapshot_key(id), &record(id, 2, SnapshotState::Deleting))
            .unwrap();
        w.set_snapshots(load(&w));
        while !w.cleanup(id, 1).unwrap().finished {}
        assert_eq!(load(&w), *w.snapshots());
    }
    assert_eq!(count_prefix(&w, PREFIX_PRESERVED), 0);
    assert_eq!(count_prefix(&w, PREFIX_SNAPSHOT), 1);
}

#[test]
fn preserved_range_covers_one_prefix_of_one_snapshot() {
    let (start, end) = preserved_range(7, PREFIX_MANIFEST);
    let inside = |k: Vec<u8>| crate::engine::in_bounds(&k, as_slice(&start), as_slice(&end));
    assert!(inside(preserved_key(7, &key(PREFIX_MANIFEST, 1, &[0; 8]))));
    assert!(inside(preserved_key(
        7,
        &key(PREFIX_MANIFEST, u64::MAX, &[255; 8])
    )));
    assert!(!inside(preserved_key(7, &key(b'I', 1, b""))));
    assert!(!inside(preserved_key(7, &key(b'R', 1, b""))));
    assert!(!inside(preserved_key(8, &key(PREFIX_MANIFEST, 1, &[0; 8]))));
}

#[test]
fn for_each_preserved_visits_every_epoch_and_only_the_prefix() {
    let engine = MemEngine::new();
    let mut w = engine.write().unwrap();
    let m = |ino| key(PREFIX_MANIFEST, ino, &[0; 8]);
    let mut want = Vec::new();
    for id in [3, 9, u64::MAX] {
        for ino in 1..=6 {
            let v = (ino != 2).then(|| vec![u8::try_from(ino).unwrap(); 3]);
            w.put(&preserved_key(id, &m(ino)), &encode_preserved(v.as_deref()))
                .unwrap();
            want.push((id, m(ino), v));
        }
        w.put(
            &preserved_key(id, &key(b'I', 1, b"")),
            &encode_preserved(None),
        )
        .unwrap();
    }
    // An epoch without manifests between the others.
    w.put(
        &preserved_key(5, &key(b'X', 1, b"a")),
        &encode_preserved(None),
    )
    .unwrap();
    let mut got = Vec::new();
    for_each_preserved(&w, PREFIX_MANIFEST, |id, k, v| {
        got.push((id, k.to_vec(), v.map(<[u8]>::to_vec)));
        Ok(())
    })
    .unwrap();
    assert_eq!(got, want);
    w.put(&preserved_key(9, &m(7)), &[9]).unwrap();
    let err = for_each_preserved(&w, PREFIX_MANIFEST, |_, _, _| Ok(())).unwrap_err();
    assert_eq!(err.kind(), ErrorKind::Corrupt);
}

/// One step stops near the byte limit even when the rows are large manifests.
#[test]
fn steps_are_bounded_by_bytes() {
    let engine = MemEngine::new();
    let big = vec![7u8; 1 << 24 >> 1];
    let mut w = CowTxn::new(
        engine.write().unwrap(),
        SnapshotSet::new(vec![
            SnapshotEpoch {
                id: 1,
                alloc_next: 100,
                state: SnapshotState::Live,
            },
            SnapshotEpoch {
                id: 2,
                alloc_next: 100,
                state: SnapshotState::Live,
            },
        ])
        .unwrap(),
    );
    for ino in 1..=20 {
        let k = key(PREFIX_MANIFEST, ino, &[0; 8]);
        // Absent at snapshot 1, large now: the preserved row is one byte.
        w.inner
            .put(&preserved_key(1, &k), &encode_preserved(None))
            .unwrap();
        w.inner.put(&k, &big).unwrap();
    }
    let mut cursor = RestoreCursor::default();
    let mut steps = 0;
    while cursor != RestoreCursor::Done {
        cursor = restore_step(&mut w, 1, &cursor, 1024).unwrap();
        steps += 1;
    }
    assert!(steps >= 3, "{steps} steps");
    assert_eq!(protected_rows(&w).len(), 0);
}

#[test]
fn only_the_first_change_after_a_snapshot_is_preserved() {
    let mut h = Harness::new(1);
    h.next_ino = 10;
    let k = key(b'I', 3, b"");
    let put = |h: &Harness, k: &[u8], v: &[u8]| {
        let w = h.engine.write().unwrap();
        let set = load(&w);
        let mut w = CowTxn::new(w, set);
        w.put(k, v).unwrap();
        w.commit(Commit::Lazy).unwrap();
    };
    put(&h, &k, b"one");
    assert_eq!(count_prefix(&h.engine.read().unwrap(), PREFIX_PRESERVED), 0);
    h.create();
    put(&h, &k, b"two");
    put(&h, &k, b"three");
    // Inode 10 was not allocated yet, and `F` is not protected.
    put(&h, &key(b'I', 10, b""), b"new");
    put(&h, &[PREFIX_FORMAT], b"format");
    let r = h.engine.read().unwrap();
    assert_eq!(count_prefix(&r, PREFIX_PRESERVED), 1);
    assert_eq!(
        r.get(&preserved_key(1, &k)).unwrap().unwrap(),
        encode_preserved(Some(b"one"))
    );
}

#[test]
fn malformed_and_oversized_rows_are_refused() {
    let engine = MemEngine::new();
    let mut w = CowTxn::new(engine.write().unwrap(), SnapshotSet::default());
    let kind = |r: Result<()>| r.unwrap_err().kind();
    assert_eq!(kind(w.put(b"I123", b"")), ErrorKind::InvalidArgument);
    assert_eq!(kind(w.delete(b"I123")), ErrorKind::InvalidArgument);
    assert_eq!(
        kind(w.put(&key(b'I', 0, b""), b"")),
        ErrorKind::InvalidArgument
    );
    let manifest = key(PREFIX_MANIFEST, 5, &[0; 8]);
    let mut value = vec![0u8; MAX_VALUE];
    assert_eq!(kind(w.put(&manifest, &value)), ErrorKind::InvalidArgument);
    value.pop();
    w.put(&manifest, &value).unwrap();
    // The largest accepted key and value can be preserved.
    let long = key(b'X', 5, &vec![b'n'; MAX_PROTECTED_KEY - 9]);
    w.put(&long, b"v").unwrap();
    w.set_snapshots(
        SnapshotSet::new(vec![SnapshotEpoch {
            id: 1,
            alloc_next: 6,
            state: SnapshotState::Live,
        }])
        .unwrap(),
    );
    w.delete(&manifest).unwrap();
    w.delete(&long).unwrap();
}

#[test]
fn snapshot_set_rejects_bad_order_and_misplaced_rows() {
    let e = |id, alloc_next| SnapshotEpoch {
        id,
        alloc_next,
        state: SnapshotState::Live,
    };
    for bad in [
        vec![e(0, 1)],
        vec![e(1, 0)],
        vec![e(2, 1), e(2, 1)],
        vec![e(3, 1), e(2, 1)],
        vec![e(1, 5), e(2, 4)],
    ] {
        assert_eq!(
            SnapshotSet::new(bad).unwrap_err().kind(),
            ErrorKind::Corrupt
        );
    }
    let engine = MemEngine::new();
    let mut w = engine.write().unwrap();
    w.put(&snapshot_key(7), &record(8, 2, SnapshotState::Live))
        .unwrap();
    let err = SnapshotSet::load(&w, |_, raw| Ok(raw)).unwrap_err();
    assert_eq!(err.kind(), ErrorKind::Corrupt);
}

#[test]
fn views_and_restores_need_a_live_snapshot_and_cleanup_a_deleted_one() {
    let mut h = Harness::new(3);
    h.create();
    h.create();
    h.delete(1);
    let r = h.engine.read().unwrap();
    let set = load(&r);
    assert_eq!(
        SnapRead::new(&r, &set, 1).unwrap_err().kind(),
        ErrorKind::Stale
    );
    assert_eq!(
        SnapRead::new(&r, &set, 9).unwrap_err().kind(),
        ErrorKind::NotFound
    );
    let mut w = CowTxn::new(h.engine.write().unwrap(), set);
    assert_eq!(
        w.cleanup(2, 1).unwrap_err().kind(),
        ErrorKind::InvalidArgument
    );
    let err = restore_step(&mut w, 1, &RestoreCursor::default(), 1).unwrap_err();
    assert_eq!(err.kind(), ErrorKind::Stale);
}

/// A row that is too large to move stays with its deleted snapshot, the rows after it are handled, and
/// the older snapshot sees it either way.
#[test]
fn a_row_too_large_to_move_waits_and_holds_up_no_other() {
    let e = MemEngine::new();
    let (big, small, gone) = (key(b'I', 1, b""), key(b'I', 2, b""), key(b'I', 9, b""));
    let mut w = e.write().unwrap();
    for (k, v) in [(&big, &[7u8; 100][..]), (&small, b"s"), (&gone, b"newer")] {
        w.put(k, v).unwrap();
    }
    w.put(&snapshot_key(4), &record(4, 5, SnapshotState::Live))
        .unwrap();
    w.put(&snapshot_key(6), &record(6, 10, SnapshotState::Live))
        .unwrap();
    let set = load(&w);
    let mut w = CowTxn::new(w, set);
    for k in [&big, &small, &gone] {
        w.put(k, b"new").unwrap();
    }
    w.put(&snapshot_key(6), &record(6, 10, SnapshotState::Deleting))
        .unwrap();
    w.set_snapshots(load(&w));
    let tight = StepLimit {
        largest_move: 50,
        ..StepLimit::from(10)
    };
    let step = |moved, dropped, too_large, finished| CleanupStep {
        moved,
        dropped,
        too_large,
        finished,
    };
    assert_eq!(w.cleanup(6, tight).unwrap(), step(1, 1, 1, false));
    assert_eq!(w.cleanup(6, tight).unwrap(), step(0, 0, 1, false));
    let old = |w: &CowTxn<_>| {
        let view = SnapRead::new(w, w.snapshots(), 4).unwrap();
        (view.get(&big).unwrap(), view.get(&small).unwrap())
    };
    let want = (Some(vec![7u8; 100]), Some(b"s".to_vec()));
    assert_eq!(old(&w), want);
    assert_eq!(w.cleanup(6, 10).unwrap(), step(1, 0, 0, true));
    assert_eq!(old(&w), want);
    assert_eq!(w.snapshots().epochs().len(), 1);
}
