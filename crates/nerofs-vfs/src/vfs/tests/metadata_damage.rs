// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Mohamed-DN and NeroFS contributors
// Additional permission under AGPL-3.0 section 7: NeroFS Plugin Exception 1.0 (LICENSE-EXCEPTION.md)

//! Damage in the metadata file of a real dataset (WP-2.5b §4.1, §7.3, §10.2): redb, journal and
//! packs in real directories.
//!
//! The `T-K2` campaign damages one place of `metadata.redb` per case, at rest or under the running
//! dataset, and compares every answer with the reference model. At rest an open must refuse the
//! file and leave it alone, or give exactly the newest state with a new boot counter: an older
//! state is a wrong answer too. `NEROFS_VFS_TK2_CASES` sets the number of cases (default 24) and
//! `NEROFS_VFS_TK2_SEED` the first seed; a printed seed and one case repeat a failure.

use std::io::{Seek, SeekFrom, Write};
use std::path::Path;
use std::sync::Arc;

use nerofs_core::id::{InodeId, Lsn};
use nerofs_core::rand::{Rng, SeededRng};
use nerofs_core::{Error, ErrorKind, Result};
use nerofs_journal::dir::FsDir;
use nerofs_metadata::engine::{Commit, MetaScrubOutcome, MetadataEngine, ReadTxn, WriteTxn};
use nerofs_metadata::redb_engine::{self, RedbBackend, RedbOptions};
use nerofs_metadata::schema::{decode_limit, encode_limit, epoch_key, inode_key};
use nerofs_storage::object::cdc::ChunkPolicy;
use nerofs_storage::object::gc::GcPolicy;
use nerofs_storage::object::tier::{FsPackBackend, LocalTier};

use super::object::make_crypto;
use super::sim_keys::SimKeys;
use super::wp25d_domains::admin;
use super::{
    DATASET, State, clock, dyn_clock, env_count, id, manual_options, model_state, root, run_vfs,
    vfs_state,
};
use crate::crypto::DatasetCrypto;
use crate::data_object::ObjectData;
use crate::model::{self, Call, Model, Op, Outcome};
use crate::vfs::scrub::{FindingClass, FindingState, RepairAction, ScrubSchedule};
use crate::vfs::{EraseOptions, FailureCause, Vfs, VfsOptions};

type Engine = nerofs_metadata::batch::BatchEngine<RedbBackend>;
type DiskVfs = Vfs<Engine, FsDir, ObjectData<FsPackBackend>>;
type Crypto = Option<Arc<DatasetCrypto>>;

const PAGE: usize = 4096;
/// Header of a redb file: the flag byte (bit 0: which slot is the newest), the two commit slots,
/// and a byte in the checksum of a slot.
const FLAGS: usize = 9;
const SLOTS: usize = 64;
const SLOT_LEN: usize = 128;
const SLOT_CHECKSUM: usize = 120;

fn metadata_file(dir: &Path) -> std::path::PathBuf {
    dir.join("m").join(redb_engine::FILE_NAME)
}

fn open_engine(dir: &Path, cache_bytes: usize) -> Result<Arc<Engine>> {
    std::fs::create_dir_all(dir.join("m")).unwrap();
    let options = RedbOptions {
        cache_bytes,
        ..RedbOptions::default()
    };
    redb_engine::open_with_options(&dir.join("m"), &options).map(Arc::new)
}

fn open_on(dir: &Path, crypto: &Crypto, engine: Arc<Engine>) -> Result<DiskVfs> {
    open_with(dir, crypto, engine, manual_options())
}

fn open_with(
    dir: &Path,
    crypto: &Crypto,
    engine: Arc<Engine>,
    options: VfsOptions,
) -> Result<DiskVfs> {
    let tier = LocalTier::open(
        FsPackBackend::open(dir.join("p"))?,
        DATASET,
        64 << 20,
        64 << 10,
    )?;
    let data = Arc::new(ObjectData::new(
        tier,
        DATASET,
        crypto.clone(),
        ChunkPolicy::TestSmallFastCdc,
        1 << 30,
    ));
    let options = VfsOptions {
        crypto: crypto.clone(),
        ..options
    };
    let journal = FsDir::create(dir.join("j"))?;
    Vfs::open(engine, journal, data, DATASET, dyn_clock(&clock()), options)
}

fn open(dir: &Path, crypto: &Crypto) -> Result<DiskVfs> {
    open_on(dir, crypto, open_engine(dir, 16 << 20)?)
}

fn copy_dataset(from: &Path, to: &Path) {
    for part in ["m", "j", "p"] {
        std::fs::create_dir_all(to.join(part)).unwrap();
        for entry in std::fs::read_dir(from.join(part)).unwrap() {
            let entry = entry.unwrap();
            std::fs::copy(entry.path(), to.join(part).join(entry.file_name())).unwrap();
        }
    }
}

fn overwrite(path: &Path, at: usize, bytes: &[u8]) {
    let mut f = std::fs::OpenOptions::new().write(true).open(path).unwrap();
    f.seek(SeekFrom::Start(at as u64)).unwrap();
    f.write_all(bytes).unwrap();
}

/// Damages the newest commit slot, so that redb falls back to the older one.
fn lose_newest_commit(dir: &Path) {
    let path = metadata_file(dir);
    let bytes = std::fs::read(&path).unwrap();
    let at = SLOTS + usize::from(bytes[FLAGS] & 1) * SLOT_LEN + SLOT_CHECKSUM;
    overwrite(&path, at, &[bytes[at] ^ 1]);
}

fn boot(v: &DiskVfs) -> u64 {
    v.epoch() >> 8
}

fn below(rng: &mut SeededRng, n: usize) -> usize {
    usize::try_from(rng.next_u64().unwrap() % (n as u64)).unwrap()
}

/// Runs one call on both; returns whether the dataset gave the model's answer.
fn both(v: &DiskVfs, m: &mut Model, call: &Call) -> bool {
    let want = model::apply(m, call, &*clock());
    run_vfs(v, call) == want
}

fn root_call(op: Op) -> Call {
    Call { who: root(), op }
}

/// Fills a dataset: enough entries for several leaf pages, then random calls.
fn fill(v: &DiskVfs, m: &mut Model, rng: &mut SeededRng, calls: usize) {
    for i in 0..150u32 {
        let call = root_call(Op::Create {
            dir: InodeId::ROOT,
            name: format!("file-{i:03}").into_bytes(),
            mode: 0o644,
        });
        assert!(both(v, m, &call));
    }
    random_calls(v, m, rng, calls);
}

fn random_calls(v: &DiskVfs, m: &mut Model, rng: &mut SeededRng, calls: usize) {
    for i in 0..calls {
        let call = model::generate_call(rng, m);
        assert!(both(v, m, &call), "{call:?}");
        if i % 7 == 0 {
            v.apply_pending().unwrap();
        }
        if i % 40 == 39 {
            v.checkpoint().unwrap();
        }
    }
}

/// Deletes everything that is not referenced any more, twice because the first pass only marks.
fn collect_garbage(v: &DiskVfs) {
    let policy = GcPolicy {
        grace_period: std::time::Duration::ZERO,
        compaction_dead_ratio_pct: 1,
        ..GcPolicy::default()
    };
    for _ in 0..2 {
        v.run_gc(&policy).unwrap();
    }
}

fn small_dataset(dir: &Path, crypto: &Crypto, seed: u64) -> (DiskVfs, Model) {
    let v = open(dir, crypto).unwrap();
    let mut m = Model::new(&*clock());
    fill(&v, &mut m, &mut SeededRng::new(seed), 60);
    (v, m)
}

/// Losing the newest commit again and again: the state comes back completely each time, and no boot
/// counter is handed out twice.
#[test]
fn a_rollback_restores_the_state_and_never_repeats_a_boot_counter() {
    for crypto in [None, Some(make_crypto(0x7B2_0001))] {
        let mut dir = tempfile::tempdir().unwrap();
        let (mut v, mut m) = small_dataset(dir.path(), &crypto, 5);
        let mut rng = SeededRng::new(6);
        let mut boots = vec![boot(&v)];
        for round in 0..8 {
            match round % 4 {
                0 => {}
                1 => random_calls(&v, &mut m, &mut rng, 5),
                2 => v.checkpoint().unwrap(),
                _ => {
                    random_calls(&v, &mut m, &mut rng, 20);
                    collect_garbage(&v);
                }
            }
            v.sync().unwrap();
            let crashed = tempfile::tempdir().unwrap();
            copy_dataset(dir.path(), crashed.path());
            drop(v);
            lose_newest_commit(crashed.path());
            v = open(crashed.path(), &crypto).unwrap();
            dir = crashed;
            assert!(
                boots.iter().all(|b| *b < boot(&v)),
                "round {round}: boot {} after {boots:?}",
                boot(&v)
            );
            boots.push(boot(&v));
            assert_eq!(vfs_state(&v).unwrap(), model_state(&m), "round {round}");
        }
    }
}

/// Commits one change without protection, as an interrupted open leaves it, and loses it.
fn lose_unprotected(from: &Path, to: &Path, change: impl FnOnce(&Engine)) {
    let engine = open_engine(from, 1 << 20).unwrap();
    change(&engine);
    copy_dataset(from, to);
    drop(engine);
    lose_newest_commit(to);
}

#[test]
fn a_boot_counter_lost_in_an_unprotected_commit_is_skipped() {
    let dir = tempfile::tempdir().unwrap();
    let (v, m) = small_dataset(dir.path(), &None, 7);
    v.close().unwrap();
    let crashed = tempfile::tempdir().unwrap();
    let mut lost = 0;
    lose_unprotected(dir.path(), crashed.path(), |e| {
        let mut w = e.write().unwrap();
        lost = decode_limit(&w.get(&epoch_key()).unwrap().unwrap()).unwrap() + 1;
        w.put(&epoch_key(), &encode_limit(lost)).unwrap();
        w.commit(Commit::Checkpoint).unwrap();
    });
    let engine = open_engine(crashed.path(), 1 << 20).unwrap();
    assert!(engine.open_report().rolled_back);
    let v = open_on(crashed.path(), &None, engine).unwrap();
    assert!(boot(&v) > lost, "boot {} after {lost}", boot(&v));
    assert_eq!(vfs_state(&v).unwrap(), model_state(&m));

    // Nothing is left to do once the replay is stored, and only the time of the repair says that there was.
    let finding = |v: &DiskVfs| {
        let mut found = v.scrub_findings(None, 2).unwrap();
        assert_eq!(found.len(), 1);
        let found = found.remove(0);
        assert_eq!(found.class, FindingClass::RolledBack);
        (found.state, found.action)
    };
    assert_eq!(finding(&v), (FindingState::Open, RepairAction::None));
    v.checkpoint().unwrap();
    assert_eq!(
        finding(&v),
        (FindingState::Repaired, RepairAction::Replayed)
    );
    let health = v.scrub_health(&ScrubSchedule::NEVER).unwrap();
    assert_eq!(health.open_damage, 0);
    assert!(health.last_repaired.is_some());
}

/// The rows of a purged dataset come back with the older commit, but not the dataset. The refusal
/// lasts: a second try gives the same answer.
#[test]
fn a_purged_dataset_does_not_come_back() {
    let dir = tempfile::tempdir().unwrap();
    let engine = open_engine(dir.path(), 1 << 20).unwrap();
    let v = open_on(dir.path(), &None, Arc::clone(&engine)).unwrap();
    v.create(&root(), InodeId::ROOT, b"f", 0o600).unwrap();
    v.checkpoint().unwrap();
    v.purge().unwrap();
    let crashed = tempfile::tempdir().unwrap();
    copy_dataset(dir.path(), crashed.path());
    drop(engine);
    lose_newest_commit(crashed.path());
    for _ in 0..2 {
        let engine = open_engine(crashed.path(), 1 << 20).unwrap();
        assert!(engine.open_report().rolled_back);
        let e = open_on(crashed.path(), &None, engine).unwrap_err();
        assert_eq!(e.kind(), ErrorKind::Corrupt, "{e}");
    }
}

/// Metadata that went back to before INIT, without a journal: a new dataset must not be created.
/// The record of a purge is in the journal, the removed rows only in the engine. Losing the newest
/// commit must not bring them back once the purge is recorded.
#[test]
fn a_purge_survives_the_loss_of_the_newest_commit() {
    let open = |dir: &Path, keys: &SimKeys| {
        let crypto = Some(keys.crypto());
        let options = VfsOptions {
            key_store: Some(keys.handle()),
            ..manual_options()
        };
        open_with(dir, &crypto, open_engine(dir, 16 << 20)?, options)
    };
    let rows_of = |v: &DiskVfs, files: &[InodeId]| {
        let r = v.inner.engine.read().unwrap();
        let of = |ino: &&InodeId| r.get(&inode_key(**ino)).unwrap().is_some();
        files.iter().filter(of).count()
    };
    for more in [false, true] {
        let dir = tempfile::tempdir().unwrap();
        let keys = SimKeys::new(0x71);
        let v = open(dir.path(), &keys).unwrap();
        let mkdir = |name: &[u8]| v.mkdir(&root(), InodeId::ROOT, name, 0o755).unwrap().ino;
        let secret = mkdir(b"secret");
        let domain = v.set_directory_domain(&admin(), secret).unwrap();
        let mut files = vec![secret];
        for i in 0..3 {
            let name = format!("f{i}");
            let file = v.create(&root(), secret, name.as_bytes(), 0o644);
            files.push(file.unwrap().ino);
        }
        v.checkpoint().unwrap();
        let options = EraseOptions {
            delay: std::time::Duration::ZERO,
        };
        v.request_erase(&admin(), domain, options).unwrap();
        assert!(v.advance_erases().unwrap().failed.is_empty());
        assert_ne!(v.list_erases().unwrap()[0].purged_at_ns, 0);
        assert_eq!(rows_of(&v, &files), 0);
        if more {
            mkdir(b"later");
            v.checkpoint().unwrap();
        }

        let lost = tempfile::tempdir().unwrap();
        copy_dataset(dir.path(), lost.path());
        lose_newest_commit(lost.path());
        keys.restart();
        let v = open(lost.path(), &keys).unwrap();
        assert_eq!(rows_of(&v, &files), 0, "more={more}");
    }
}

#[test]
fn a_rollback_to_an_empty_engine_without_a_journal_is_refused() {
    let dir = tempfile::tempdir().unwrap();
    let crashed = tempfile::tempdir().unwrap();
    for part in ["m", "j", "p"] {
        std::fs::create_dir_all(dir.path().join(part)).unwrap();
    }
    lose_unprotected(dir.path(), crashed.path(), |e| {
        let mut w = e.write().unwrap();
        w.put(b"F", b"any state").unwrap();
        w.set_applied_lsn(Lsn::new(1)).unwrap();
        w.commit(Commit::Checkpoint).unwrap();
    });
    for _ in 0..2 {
        let e = open(crashed.path(), &None).unwrap_err();
        assert_eq!(e.kind(), ErrorKind::Corrupt, "{e}");
    }
}

/// §4.1, last row: damage found while running, by a read or by the scrub, stops the writes and
/// keeps the file; the dataset opens again once the medium gives the right bytes back.
#[test]
fn damage_found_while_running_stops_writes_and_the_dataset_reopens() {
    for by_scrub in [false, true] {
        let dir = tempfile::tempdir().unwrap();
        let (v, m) = small_dataset(dir.path(), &None, 8);
        v.close().unwrap();
        let engine = open_engine(dir.path(), 0).unwrap();
        let v = open_on(dir.path(), &None, Arc::clone(&engine)).unwrap();
        let path = metadata_file(dir.path());
        let good = std::fs::read(&path).unwrap();
        // The page of every inode row; other pages stay intact.
        let mut bad = good.clone();
        for page in bad.chunks_mut(PAGE).skip(1).filter(|p| p[0] == 1) {
            page[PAGE / 2] ^= 0x40;
        }
        std::fs::write(&path, &bad).unwrap();
        if by_scrub {
            let step = engine.scrub_step(0, usize::MAX).unwrap();
            assert_eq!(step.outcome(), MetaScrubOutcome::Damaged);
            // What the scrub of the VFS does with that outcome.
            let e = Error::new(ErrorKind::Corrupt, "damaged metadata");
            v.inner.fail(FailureCause::Engine, &e);
        } else {
            let e = v.getattr(InodeId::ROOT).unwrap_err();
            assert_eq!(e.kind(), ErrorKind::Corrupt, "{e}");
        }
        assert_eq!(v.failures(), [FailureCause::Engine]);
        let e = v.create(&root(), InodeId::ROOT, b"new", 0o600).unwrap_err();
        assert_eq!(e.kind(), ErrorKind::ReadOnly, "{e}");
        assert_eq!(v.checkpoint().unwrap_err().kind(), ErrorKind::ReadOnly);
        drop(v);
        drop(engine);
        assert!(std::fs::read(&path).unwrap() == bad, "the file was changed");

        let e = open_engine(dir.path(), 1 << 20).unwrap_err();
        assert_eq!(e.kind(), ErrorKind::Corrupt, "{e}");
        assert!(std::fs::read(&path).unwrap() == bad, "the file was changed");
        std::fs::write(&path, &good).unwrap();
        let v = open(dir.path(), &None).unwrap();
        assert_eq!(vfs_state(&v).unwrap(), model_state(&m));
        v.create(&root(), InodeId::ROOT, b"new", 0o600).unwrap();
    }
}

/// A dataset to start cases from.
struct Template {
    crypto: Crypto,
    /// Closed cleanly.
    clean: tempfile::TempDir,
    /// As a killed process leaves it, with records that only the journal holds.
    killed: tempfile::TempDir,
    clean_model: Model,
    killed_model: Model,
    boot: u64,
}

impl Template {
    fn new(seed: u64, encrypted: bool) -> Self {
        let crypto = encrypted.then(|| make_crypto(seed));
        let clean = tempfile::tempdir().unwrap();
        let killed = tempfile::tempdir().unwrap();
        let mut rng = SeededRng::new(seed);
        let v = open(clean.path(), &crypto).unwrap();
        let mut m = Model::new(&*clock());
        fill(&v, &mut m, &mut rng, 130);
        collect_garbage(&v);
        random_calls(&v, &mut m, &mut rng, 20);
        v.sync().unwrap();
        copy_dataset(clean.path(), killed.path());
        let killed_model = m.clone();
        random_calls(&v, &mut m, &mut rng, 50);
        let boot = boot(&v);
        v.close().unwrap();
        Self {
            crypto,
            clean,
            killed,
            clean_model: m,
            killed_model,
            boot,
        }
    }
}

/// Changes one place of the file; returns what was done.
fn damage(rng: &mut SeededRng, path: &Path) -> String {
    let file = std::fs::read(path).unwrap();
    let pages = |wanted: fn(u8) -> bool| -> Vec<usize> {
        (1..file.len() / PAGE)
            .map(|p| p * PAGE)
            .filter(|at| wanted(file[*at]))
            .collect()
    };
    // The first byte of a redb page is its type.
    let (target, places, len) = match below(rng, 7) {
        0 => ("header", vec![0], SLOTS),
        1 => ("slot 0", vec![SLOTS], SLOT_LEN),
        2 => ("slot 1", vec![SLOTS + SLOT_LEN], SLOT_LEN),
        3 | 4 => ("leaf", pages(|t| t == 1), PAGE),
        5 => ("branch", pages(|t| t == 2), PAGE),
        _ => ("other page", pages(|t| t != 1 && t != 2), PAGE),
    };
    // Not every small file has pages of each type.
    let (target, places) = if places.is_empty() {
        ("any page", pages(|_| true))
    } else {
        (target, places)
    };
    loop {
        let start = places[below(rng, places.len())];
        let page = start / PAGE * PAGE;
        let (kind, at, bytes) = match below(rng, 4) {
            0 => {
                let at = start + below(rng, len);
                ("bit flip", at, vec![file[at] ^ (1u8 << below(rng, 8))])
            }
            1 => {
                let from = below(rng, len);
                let mut bytes = vec![0u8; 1 + below(rng, 64.min(len - from))];
                rng.fill_bytes(&mut bytes).unwrap();
                ("random bytes", start + from, bytes)
            }
            2 => ("zeroed page", page, vec![0u8; PAGE]),
            _ => {
                let other = below(rng, file.len() / PAGE) * PAGE;
                (
                    "other page's bytes",
                    page,
                    file[other..other + PAGE].to_vec(),
                )
            }
        };
        if file[at..at + bytes.len()] != bytes[..] {
            overwrite(path, at, &bytes);
            return format!("{kind} in {target} at {at}");
        }
    }
}

#[derive(Debug, Default)]
struct Tally {
    refused: usize,
    rolled_back: usize,
    opened: usize,
    stopped_while_running: usize,
    failed_calls: usize,
}

/// Opens a dataset whose metadata was damaged. Any state other than the newest one is wrong.
fn open_damaged(
    dir: &Path,
    crypto: &Crypto,
    newest: &[State],
    last_boot: u64,
    tally: &mut Tally,
    what: &str,
) {
    let path = metadata_file(dir);
    let before = std::fs::read(&path).unwrap();
    let engine = match open_engine(dir, 16 << 20) {
        Ok(engine) => engine,
        Err(e) => {
            assert!(
                matches!(e.kind(), ErrorKind::Corrupt | ErrorKind::UnsupportedFormat),
                "{what}: refused with {e}"
            );
            assert!(
                std::fs::read(&path).unwrap() == before,
                "{what}: the refused file was changed"
            );
            tally.refused += 1;
            return;
        }
    };
    tally.rolled_back += usize::from(engine.open_report().rolled_back);
    // The journal and the packs are intact, and they reach back to either commit.
    let v = match open_on(dir, crypto, engine) {
        Ok(v) => v,
        Err(e) => panic!("{what}: the older commit could not be replayed: {e}"),
    };
    tally.opened += 1;
    assert!(
        boot(&v) > last_boot,
        "{what}: boot counter {} after {last_boot}",
        boot(&v)
    );
    let state = vfs_state(&v).unwrap_or_else(|e| panic!("{what}: read failed after open: {e}"));
    assert!(
        newest.contains(&state),
        "{what}: not the newest state (rolled back: {})",
        tally.rolled_back
    );
    v.create(&root(), InodeId::ROOT, b"after the damage", 0o600)
        .unwrap();
    v.close().unwrap();
}

fn case_at_rest(t: &Template, rng: &mut SeededRng, tally: &mut Tally, seed: u64) {
    let d = tempfile::tempdir().unwrap();
    let killed = below(rng, 3) != 0;
    let (from, m) = if killed {
        (&t.killed, &t.killed_model)
    } else {
        (&t.clean, &t.clean_model)
    };
    copy_dataset(from.path(), d.path());
    let done = damage(rng, &metadata_file(d.path()));
    let what = format!(
        "seed {seed}, at rest, killed {killed}, encrypted {}, {done}",
        t.crypto.is_some()
    );
    open_damaged(d.path(), &t.crypto, &[model_state(m)], t.boot, tally, &what);
}

/// Whether an error of a call on damaged metadata is an honest one: damage, or the dataset that
/// has stopped because of it.
fn honest(e: ErrorKind) -> bool {
    matches!(e, ErrorKind::Corrupt | ErrorKind::ReadOnly | ErrorKind::Io)
}

/// Reads every inode, directory, file and link on its own, so that one failure hides no other
/// answer. Returns the number of failed calls.
fn read_everything(v: &DiskVfs, m: &Model, what: &str) -> usize {
    let mut failed = 0;
    for a in m.all_attrs() {
        let ino = a.ino;
        let mut calls = vec![Op::Getattr { ino }];
        if m.dir_entries(ino).is_some() {
            calls.push(Op::Readdir {
                dir: ino,
                cookie: 0,
                verifier: 0,
                limit: model::MAX_READDIR,
            });
            for (name, _) in m.dir_entries(ino).unwrap() {
                calls.push(Op::Lookup { dir: ino, name });
            }
            calls.push(Op::Lookup {
                dir: ino,
                name: b"no such name".to_vec(),
            });
        } else if m.file_bytes(ino).is_some() {
            calls.push(Op::Read {
                ino,
                offset: 0,
                len: model::MAX_IO,
            });
        } else {
            calls.push(Op::Readlink { ino });
        }
        for op in calls {
            let call = root_call(op);
            let want = model::apply(&mut m.clone(), &call, &*clock());
            match run_vfs(v, &call) {
                got if got == want => {}
                Outcome::Err(e) if honest(e) => failed += 1,
                got => panic!("{what}: wrong answer to {call:?}: {got:?}, expected {want:?}"),
            }
        }
    }
    failed
}

fn case_running(t: &Template, rng: &mut SeededRng, tally: &mut Tally, seed: u64) {
    let d = tempfile::tempdir().unwrap();
    copy_dataset(t.clean.path(), d.path());
    let engine = open_engine(d.path(), 0).unwrap();
    let v = open_on(d.path(), &t.crypto, engine).unwrap();
    let mut m = t.clean_model.clone();
    // The ids that were reserved but not used before the restart are skipped.
    assert!(m.set_next_inode(id(v.next_inode_id().unwrap())));
    random_calls(&v, &mut m, rng, 10);
    if below(rng, 2) == 0 {
        v.checkpoint().unwrap();
    }
    v.sync().unwrap();
    let path = metadata_file(d.path());
    let done = damage(rng, &path);
    let what = format!(
        "seed {seed}, running, encrypted {}, {done}",
        t.crypto.is_some()
    );

    let mut failed = read_everything(&v, &m, &what);
    let damaged = std::fs::read(&path).unwrap();
    let stopped = failed > 0;
    assert_eq!(
        stopped,
        v.failures() == [FailureCause::Engine],
        "{what}: {failed} calls failed, failures {:?}",
        v.failures()
    );
    // One more change and a checkpoint. An error may come after the record was logged.
    let before = model_state(&m);
    let call = root_call(Op::Mkdir {
        dir: InodeId::ROOT,
        name: b"made on damaged metadata".to_vec(),
        mode: 0o755,
    });
    let want = model::apply(&mut m, &call, &*clock());
    let after = model_state(&m);
    let newest = match run_vfs(&v, &call) {
        got if got == want => vec![after],
        Outcome::Err(e) if honest(e) => vec![before, after],
        got => panic!("{what}: {call:?} gave {got:?}"),
    };
    if let Err(e) = v.checkpoint() {
        assert!(honest(e.kind()), "{what}: checkpoint: {e}");
        failed += 1;
    }
    tally.failed_calls += failed;
    tally.stopped_while_running += usize::from(!v.failures().is_empty());
    let last_boot = boot(&v);
    drop(v);
    if stopped {
        assert!(
            std::fs::read(&path).unwrap() == damaged,
            "{what}: the file was changed after the damage was found"
        );
    }
    let what = format!("{what}, reopened");
    open_damaged(d.path(), &t.crypto, &newest, last_boot, tally, &what);
}

/// `T-K2` through the VFS.
#[test]
fn damaged_metadata_never_gives_a_wrong_answer() {
    /// Cases that share the two templates.
    const GROUP: u64 = 100;
    let cases = env_count("NEROFS_VFS_TK2_CASES", 24);
    let base = env_count("NEROFS_VFS_TK2_SEED", 0x07b2_1000);
    let (mut at_rest, mut running) = (Tally::default(), Tally::default());
    let mut templates: Option<(u64, [Template; 2])> = None;
    for seed in base..base + cases {
        let group = seed / GROUP;
        if templates.as_ref().is_none_or(|(g, _)| *g != group) {
            templates = Some((group, [false, true].map(|enc| Template::new(group, enc))));
        }
        let t = &templates.as_ref().unwrap().1[usize::from(seed & 2 != 0)];
        let mut rng = SeededRng::new(seed);
        if seed & 1 == 0 {
            case_at_rest(t, &mut rng, &mut at_rest, seed);
        } else {
            case_running(t, &mut rng, &mut running, seed);
        }
    }
    println!("T-K2 through the VFS: {cases} cases from seed {base}, no wrong answer");
    println!("  at rest: {at_rest:?}");
    println!("  running: {running:?}");
}
