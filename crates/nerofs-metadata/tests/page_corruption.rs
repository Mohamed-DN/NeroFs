// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Mohamed-DN and NeroFS contributors
// Additional permission under AGPL-3.0 section 7: NeroFS Plugin Exception 1.0 (LICENSE-EXCEPTION.md)

//! `T-K2` (WP-2.5b §10.2): seeded corruption of the metadata file, at rest and under a running
//! engine.
//!
//! Each case damages one place of `metadata.redb` (header, commit slots, leaf, branch or other
//! pages), then gets every key and scans the full range. Every answer must equal the model or be
//! `Corrupt`; a missing key counts as a wrong read. A state older than the newest commit is only
//! accepted if the engine reported the rollback.
//!
//! The control tests run the same reader with the checks turned off and must see wrong reads;
//! otherwise the harness could not notice them at all.
//!
//! `NEROFS_TK2_CASES` sets the number of cases (default 24; `T-K2` needs at least 1000).
//! `NEROFS_TK2_SEED` sets the first seed: with it and one case, a failed case runs again.

#![allow(
    clippy::unwrap_used,
    clippy::disallowed_methods,
    clippy::disallowed_types,
    reason = "test helpers damage real files and read the case count from the environment"
)]

use std::collections::BTreeMap;
use std::io::{Seek, SeekFrom, Write};
use std::ops::Bound;
use std::path::{Path, PathBuf};

use nerofs_core::id::Lsn;
use nerofs_core::rand::{Rng, SeededRng};
use nerofs_core::{ErrorKind, Result};
use nerofs_metadata::batch::BatchEngine;
use nerofs_metadata::engine::{Commit, MetadataEngine, ReadTxn, WriteTxn};
use nerofs_metadata::redb_engine::{RedbBackend, RedbOptions, open_with_options};

type Model = BTreeMap<Vec<u8>, Vec<u8>>;
/// The state at each applied LSN.
type Models = BTreeMap<u64, Model>;
type Engine = BatchEngine<RedbBackend>;

const PAGE: usize = 4096;
/// Key numbers in use; some of them are never written or deleted again.
const KEYS: u32 = 700;
/// Small, so that most reads of a running engine need the file.
const CACHE_BYTES: usize = 64 * 1024;

/// What the values look like to the engine: plain records, or sealed ones (random bytes).
#[derive(Debug, Clone, Copy)]
enum Style {
    Plain,
    Sealed,
}

fn env_u64(name: &str, default: u64) -> u64 {
    std::env::var(name).map_or(default, |v| v.parse().unwrap())
}

fn below(rng: &mut SeededRng, n: usize) -> usize {
    usize::try_from(rng.next_u64().unwrap() % (n as u64)).unwrap()
}

fn key(n: u32) -> Vec<u8> {
    format!("k{n:05}").into_bytes()
}

fn value(style: Style, n: u32, version: u64) -> Vec<u8> {
    let mut rng = SeededRng::new((version << 32) | u64::from(n));
    // Some values need more than one page.
    let len = if n.is_multiple_of(97) {
        9000
    } else {
        20 + below(&mut rng, 400)
    };
    let mut out = vec![0u8; len];
    match style {
        Style::Plain => {
            let text = format!("inode {n} version {version};");
            for (to, from) in out.iter_mut().zip(text.bytes().cycle()) {
                *to = from;
            }
        }
        Style::Sealed => rng.fill_bytes(&mut out).unwrap(),
    }
    out
}

fn metadata_file(dir: &Path) -> PathBuf {
    dir.join("metadata.redb")
}

/// The changes that lead to the state at `lsn`; `None` deletes the key.
fn changes(style: Style, lsn: u64) -> Vec<(Vec<u8>, Option<Vec<u8>>)> {
    (0..KEYS)
        .filter_map(|n| {
            let change = match lsn {
                1 if n < 600 => Some(true),
                2 if n.is_multiple_of(5) || (600..650).contains(&n) => Some(true),
                2 if n.is_multiple_of(7) => Some(false),
                3 if n.is_multiple_of(11) && n < 650 => Some(true),
                3 if n.is_multiple_of(13) => Some(false),
                // Later ones are the small commits of a running engine.
                4.. if u64::from(n) % 50 == lsn % 50 => Some(true),
                _ => None,
            };
            change.map(|put| (key(n), put.then(|| value(style, n, lsn))))
        })
        .collect()
}

/// Commits the changes of `lsn` and records the new state in the models, also if the commit fails:
/// it may have become durable.
fn commit(
    engine: &Engine,
    models: &mut Models,
    style: Style,
    lsn: u64,
    mode: Commit,
) -> Result<()> {
    let batch = changes(style, lsn);
    let mut model = models.get(&(lsn - 1)).unwrap().clone();
    for (k, v) in &batch {
        match v {
            Some(v) => {
                model.insert(k.clone(), v.clone());
            }
            None => {
                model.remove(k);
            }
        }
    }
    models.insert(lsn, model);
    let mut w = engine.write()?;
    for (k, v) in &batch {
        match v {
            Some(v) => w.put(k, v)?,
            None => w.delete(k)?,
        }
    }
    w.set_applied_lsn(Lsn::new(lsn))?;
    w.commit(mode)
}

/// The file contents that the cases start from.
struct Template {
    style: Style,
    models: Models,
    /// Closed cleanly at LSN 3.
    clean: Vec<u8>,
    /// As a killed process leaves it after the checkpoint at LSN 2.
    crashed: Vec<u8>,
}

impl Template {
    fn new(style: Style) -> Self {
        let d = tempfile::tempdir().unwrap();
        let mut models = Models::from([(0, Model::new())]);
        let engine = open_with_options(d.path(), &RedbOptions::default()).unwrap();
        commit(&engine, &mut models, style, 1, Commit::Checkpoint).unwrap();
        commit(&engine, &mut models, style, 2, Commit::Checkpoint).unwrap();
        let crashed = std::fs::read(metadata_file(d.path())).unwrap();
        commit(&engine, &mut models, style, 3, Commit::Lazy).unwrap();
        drop(engine);
        let clean = std::fs::read(metadata_file(d.path())).unwrap();
        Self {
            style,
            models,
            clean,
            crashed,
        }
    }
}

/// One change of the file.
#[derive(Debug)]
struct Damage {
    target: &'static str,
    kind: &'static str,
    at: usize,
    bytes: Vec<u8>,
}

impl Damage {
    /// Draws a place and a kind until the bytes really change.
    fn draw(rng: &mut SeededRng, file: &[u8]) -> Self {
        let pages = |wanted: fn(u8) -> bool| -> Vec<usize> {
            (1..file.len() / PAGE)
                .map(|p| p * PAGE)
                .filter(|at| wanted(file[*at]))
                .collect()
        };
        // The first byte of a redb page is its type. A block inside a longer page can look like
        // either; it is damaged all the same.
        let (target, places, len) = match below(rng, 6) {
            0 => ("header", vec![0], 64),
            1 => ("slot 0", vec![64], 128),
            2 => ("slot 1", vec![192], 128),
            3 => ("leaf", pages(|t| t == 1), PAGE),
            4 => ("branch", pages(|t| t == 2), PAGE),
            _ => ("other page", pages(|t| t != 1 && t != 2), PAGE),
        };
        assert!(!places.is_empty(), "the file has no {target}");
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
                return Self {
                    target,
                    kind,
                    at,
                    bytes,
                };
            }
        }
    }

    /// Writes into the file as it is, so that an engine which has it open sees the change.
    fn apply(&self, path: &Path) {
        overwrite(path, self.at, &self.bytes);
    }

    /// Offsets of the blocks with a changed byte.
    fn blocks(&self, before: &[u8]) -> Vec<u64> {
        let mut blocks: Vec<u64> = self
            .bytes
            .iter()
            .enumerate()
            .filter(|(i, b)| before[self.at + i] != **b)
            .map(|(i, _)| ((self.at + i) / PAGE * PAGE) as u64)
            .collect();
        blocks.dedup();
        blocks
    }
}

fn overwrite(path: &Path, at: usize, bytes: &[u8]) {
    let mut f = std::fs::OpenOptions::new().write(true).open(path).unwrap();
    f.seek(SeekFrom::Start(at as u64)).unwrap();
    f.write_all(bytes).unwrap();
}

/// What the reads of one engine gave.
#[derive(Debug, Default)]
struct Reads {
    right: usize,
    corrupt: usize,
    /// Wrong answers and errors other than `Corrupt`.
    wrong: Vec<String>,
}

impl Reads {
    fn note<T: PartialEq>(&mut self, what: &str, got: Result<T>, expected: &T) {
        match got {
            Ok(v) if v == *expected => self.right += 1,
            Ok(_) => self.wrong.push(format!("{what}: wrong data")),
            Err(e) if e.kind() == ErrorKind::Corrupt => self.corrupt += 1,
            Err(e) => self.wrong.push(format!("{what}: {e}")),
        }
    }
}

/// Gets every key, scans the whole range at once and in parts, and compares with the model.
fn read_everything(engine: &Engine, lsn: u64, model: &Model) -> Reads {
    let mut reads = Reads::default();
    let r = match engine.read() {
        Ok(r) => r,
        Err(e) => {
            reads.note("snapshot", Err(e), &());
            return reads;
        }
    };
    reads.note("applied LSN", r.applied_lsn(), &Lsn::new(lsn));
    for n in 0..KEYS {
        let k = key(n);
        reads.note(&format!("get {n}"), r.get(&k), &model.get(&k).cloned());
    }
    let all: Vec<_> = model.iter().map(|(k, v)| (k.clone(), v.clone())).collect();
    reads.note(
        "full scan",
        r.range(Bound::Unbounded, Bound::Unbounded, usize::MAX),
        &all,
    );
    let mut from: Option<Vec<u8>> = None;
    for part in all.chunks(64) {
        let start = from.as_deref().map_or(Bound::Unbounded, Bound::Excluded);
        reads.note(
            "scan in parts",
            r.range(start, Bound::Unbounded, 64),
            &part.to_vec(),
        );
        from = part.last().map(|(k, _)| k.clone());
    }
    reads
}

#[derive(Debug, Default)]
struct Tally {
    refused: usize,
    rolled_back: usize,
    intact: usize,
    corrupt_reads: usize,
    /// Cases in which a get or scan met the damage.
    cases_seen_by_reads: usize,
    scrub_found: usize,
    scrub_unsynced: usize,
}

/// Opens a damaged file. It must be refused without a change, or give the newest state, or give an
/// older one and say so.
fn open_damaged(dir: &Path, models: &Models, newest: &[u64], tally: &mut Tally, what: &str) {
    let path = metadata_file(dir);
    let before = std::fs::read(&path).unwrap();
    let engine = match open_with_options(dir, &RedbOptions::default()) {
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
    let report = engine.open_report();
    assert!(report.verified, "{what}: opened without a check");
    let lsn = engine.read().unwrap().applied_lsn().unwrap().get();
    if report.rolled_back {
        tally.rolled_back += 1;
    } else {
        assert!(
            newest.contains(&lsn),
            "{what}: opened at LSN {lsn} without reporting a rollback"
        );
        tally.intact += 1;
    }
    let model = models.get(&lsn);
    assert!(model.is_some(), "{what}: opened at unknown LSN {lsn}");
    let reads = read_everything(&engine, lsn, model.unwrap());
    // The complete check passed, so nothing may be damaged.
    assert!(
        reads.wrong.is_empty() && reads.corrupt == 0,
        "{what}: {reads:?}"
    );
}

fn case_at_rest(t: &Template, rng: &mut SeededRng, tally: &mut Tally, seed: u64) {
    let d = tempfile::tempdir().unwrap();
    let (image, newest) = if below(rng, 2) == 0 {
        (&t.clean, 3)
    } else {
        (&t.crashed, 2)
    };
    let damage = Damage::draw(rng, image);
    let what = format!(
        "seed {seed}, at rest, {:?}, newest LSN {newest}, {} in {} at {}",
        t.style, damage.kind, damage.target, damage.at
    );
    let path = metadata_file(d.path());
    std::fs::write(&path, image).unwrap();
    damage.apply(&path);
    open_damaged(d.path(), &t.models, &[newest], tally, &what);
}

/// Runs a scrub over the whole file: the damaged blocks and no others must be reported.
fn scrub(engine: &Engine, damaged: &[u64], tally: &mut Tally, what: &str) {
    let (mut from, mut found, mut unchecked) = (0, Vec::new(), 0);
    loop {
        let step = engine.scrub_step(from, 256 * 1024).unwrap();
        found.extend(step.findings.iter().map(|f| f.offset));
        unchecked += step.unchecked_bytes;
        match step.next {
            Some(next) => from = next,
            None => break,
        }
    }
    if found == damaged {
        tally.scrub_found += 1;
        return;
    }
    // redb may have written pages after the last sync; the scrub must then say that it did not
    // check them.
    assert!(
        found.is_empty() && unchecked > 0,
        "{what}: scrub reported blocks {found:?}, damaged are {damaged:?}"
    );
    tally.scrub_unsynced += 1;
}

fn case_running(t: &Template, rng: &mut SeededRng, tally: &mut Tally, seed: u64) {
    let d = tempfile::tempdir().unwrap();
    let path = metadata_file(d.path());
    std::fs::write(&path, &t.clean).unwrap();
    let options = RedbOptions {
        cache_bytes: CACHE_BYTES,
        ..RedbOptions::default()
    };
    let engine = open_with_options(d.path(), &options).unwrap();
    let mut models = t.models.clone();
    // Some blocks have hashes from the open, others from this commit.
    commit(&engine, &mut models, t.style, 4, Commit::Checkpoint).unwrap();

    let before = std::fs::read(&path).unwrap();
    let damage = Damage::draw(rng, &before);
    let what = format!(
        "seed {seed}, running, {:?}, {} in {} at {}",
        t.style, damage.kind, damage.target, damage.at
    );
    damage.apply(&path);

    // Without the scrub first in some cases, since it could hide a difference in the reads.
    if below(rng, 2) == 0 {
        scrub(&engine, &damage.blocks(&before), tally, &what);
    }
    let reads = read_everything(&engine, 4, &models[&4]);
    assert!(reads.wrong.is_empty(), "{what}: {reads:?}");
    tally.corrupt_reads += reads.corrupt;
    tally.cases_seen_by_reads += usize::from(reads.corrupt > 0);

    let newest: &[u64] = match commit(&engine, &mut models, t.style, 5, Commit::Checkpoint) {
        Ok(()) => {
            let reads = read_everything(&engine, 5, &models[&5]);
            assert!(reads.wrong.is_empty(), "{what}, after a commit: {reads:?}");
            tally.corrupt_reads += reads.corrupt;
            &[5]
        }
        Err(e) => {
            assert_eq!(e.kind(), ErrorKind::Corrupt, "{what}: commit failed: {e}");
            &[4, 5]
        }
    };
    drop(engine);
    open_damaged(
        d.path(),
        &models,
        newest,
        tally,
        &format!("{what}, reopened"),
    );
}

#[test]
fn no_read_of_a_damaged_file_is_wrong() {
    let cases = env_u64("NEROFS_TK2_CASES", 24);
    let base = env_u64("NEROFS_TK2_SEED", 0x07b2_0000);
    let templates = [Template::new(Style::Plain), Template::new(Style::Sealed)];
    let (mut at_rest, mut running) = (Tally::default(), Tally::default());
    for seed in base..base + cases {
        // Everything follows from the seed, so one case can be run again alone.
        let mut rng = SeededRng::new(seed);
        let t = &templates[usize::from(seed & 2 != 0)];
        if seed & 1 == 0 {
            case_at_rest(t, &mut rng, &mut at_rest, seed);
        } else {
            case_running(t, &mut rng, &mut running, seed);
        }
    }
    println!("T-K2: {cases} cases from seed {base}, no wrong read");
    println!("  at rest: {at_rest:?}");
    println!("  running: {running:?}");
}

/// Changes one byte in every copy of some current values.
fn damage_values(path: &Path, model: &Model) {
    let file = std::fs::read(path).unwrap();
    for (k, v) in model.iter().step_by(60) {
        let copies: Vec<usize> = (0..file.len() - v.len())
            .filter(|at| file[*at] == v[0] && file[*at..].starts_with(v))
            .collect();
        assert!(!copies.is_empty(), "the value of {k:?} is not in the file");
        for at in copies {
            let middle = at + v.len() / 2;
            overwrite(path, middle, &[file[middle] ^ 0x10]);
        }
    }
}

const UNCHECKED: RedbOptions = RedbOptions {
    cache_bytes: CACHE_BYTES,
    check_integrity_on_open: false,
    check_blocks: false,
    check_memory_bytes: 0,
    open_if_inconclusive: false,
};

/// Control run: redb alone gives wrong data from a damaged file, and this harness notices it.
#[test]
fn control_without_checks_the_harness_sees_wrong_reads() {
    let t = Template::new(Style::Sealed);
    for running in [false, true] {
        let d = tempfile::tempdir().unwrap();
        let path = metadata_file(d.path());
        std::fs::write(&path, &t.clean).unwrap();
        let engine = if running {
            let engine = open_with_options(d.path(), &UNCHECKED).unwrap();
            damage_values(&path, &t.models[&3]);
            engine
        } else {
            damage_values(&path, &t.models[&3]);
            open_with_options(d.path(), &UNCHECKED).unwrap()
        };
        let reads = read_everything(&engine, 3, &t.models[&3]);
        let gets = reads.wrong.iter().filter(|w| w.starts_with("get")).count();
        println!("control, running {running}: {gets} wrong gets");
        assert!(
            gets > 0 && reads.wrong.iter().any(|w| w.starts_with("full scan")),
            "running {running}: the harness did not notice the damage: {reads:?}"
        );
    }
}
