// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Mohamed-DN and NeroFS contributors
// Additional permission under AGPL-3.0 section 7: NeroFS Plugin Exception 1.0 (LICENSE-EXCEPTION.md)

//! Real-file tests (`WP-1.5.md` §8.5): the redb engine, `FsDir` journal and `NativeData` on
//! temporary directories.
//!
//! The SIGKILL loop follows `nerofs-metadata/tests/crash_replay.rs`. The parent generates
//! operations with the reference model (plus some large writes and many entries in one
//! directory) and streams them to a child process (this test binary, test `kill_child`), which
//! runs them on the real stack with the applier thread and reports `DONE <n> <last LSN> <outcome
//! hash> <checkpoints> <retired segments>` after each one. The parent checks every reported
//! outcome against the model, kills the child at a random moment, recovers the dataset itself
//! and checks: the recovered journal end covers every `local-durable` acknowledgement; the state
//! equals the model after the last reported operation whose LSN it covers (or after the
//! operation that was running when the kill came); the next inode id is above every id the model
//! handed out; the engine holds no orphan inode or entry; the host files are exactly the live
//! files, with the model's bytes. Then the next child continues. Checkpoints run every 16 KiB of
//! journal or 100 ms and segments are 16 KiB, so kills land in checkpoints and retirements too;
//! the run asserts that both happened.
//!
//! `NEROFS_VFS_KILL_ITERS` sets the number of kills (default 3), `NEROFS_VFS_KILL_DIR` the
//! directory under which the dataset lives (default: the system temporary directory) and
//! `NEROFS_VFS_KILL_SEED` the seed (printed at the start). The parent stays small: the generator
//! truncates when the live file bytes exceed 64 MiB, a fresh dataset starts every
//! `NEROFS_VFS_KILL_EPOCH` kills (default 250; the sequence stays deterministic), a progress line
//! goes to stderr every 100 kills, and the parent's resident memory must stay below
//! `NEROFS_VFS_KILL_MAX_RSS_MIB` (default 1024). One run uses one disk; the lab run of
//! step 1.5's G4 is three runs, one per ext4 disk of R-P-2, for example:
//!
//! ```text
//! for d in /mnt/disk1 /mnt/disk2 /mnt/disk3; do
//!   NEROFS_VFS_KILL_ITERS=3400 NEROFS_VFS_KILL_DIR=$d \
//!     cargo test --release -p nerofs-vfs --lib vfs::tests::real::sigkill -- --nocapture
//! done
//! ```

use std::collections::BTreeMap;
use std::fmt::Write as _;
use std::io::{BufRead, BufReader, Write};
use std::os::unix::fs::PermissionsExt;
use std::path::Path;
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicI64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use nerofs_core::durability::Durability;
use nerofs_core::id::{InodeId, Lsn};
use nerofs_core::rand::{Rng, SeededRng};
use nerofs_core::time::{Clock, ManualClock, MonoInstant, SystemClock, Timestamp};
use nerofs_journal::JournalOptions;
use nerofs_journal::dir::FsDir;
use nerofs_metadata::batch::BatchEngine;
use nerofs_metadata::redb_engine::{self, RedbBackend};
use nerofs_storage::{BlockingPool, BlockingPoolConfig, IoBackend};

use super::crash::model_next;
use super::{
    DATASET, START_NANOS, acks_durably, engine_counts, env_count, model_state, run_vfs, vfs_state,
};
use crate::data_native::NativeData;
use crate::model::{self, Model, Op, Outcome, SetAttr};
use crate::vfs::{ApplierMode, Vfs, VfsOptions};

type RealEngine = BatchEngine<RedbBackend>;
type RealVfs = Vfs<RealEngine, FsDir, NativeData>;

const CHILD_ENV: &str = "NEROFS_VFS_KILL_CHILD_DIR";
const WALL_ENV: &str = "NEROFS_VFS_KILL_CHILD_WALL";
/// Operations generated per child at most; the pipe keeps planning just ahead of the child.
const OPS_PER_CHILD: usize = 20_000;
const WALL_STEP: i64 = 1_000_003;
/// Live file bytes above which the generator truncates instead of growing the dataset further.
const LIVE_CAP: u64 = 64 * 1024 * 1024;
/// A fresh dataset after this many kills by default (`NEROFS_VFS_KILL_EPOCH`).
const DEFAULT_EPOCH: u64 = 250;
/// Default bound on the parent's resident memory (`NEROFS_VFS_KILL_MAX_RSS_MIB`).
const DEFAULT_MAX_RSS_MIB: u64 = 1024;
/// A progress line on stderr every this many kills.
const PROGRESS_EVERY: u64 = 100;

/// The parent's resident set size in MiB (`VmRSS` of `/proc/self/status`).
fn rss_mib() -> u64 {
    let status = std::fs::read_to_string("/proc/self/status").unwrap();
    let kib: u64 = status
        .lines()
        .find_map(|l| l.strip_prefix("VmRSS:"))
        .and_then(|v| v.trim().strip_suffix("kB"))
        .and_then(|v| v.trim().parse().ok())
        .expect("VmRSS in /proc/self/status");
    kib / 1024
}

/// Bytes held by the regular files of the model.
fn live_bytes(m: &Model) -> u64 {
    m.all_attrs()
        .iter()
        .filter(|a| a.file_type == model::FileType::Regular)
        .map(|a| a.size)
        .sum()
}

/// Wall time set per operation (so the parent's model sees the same times); monotonic time
/// from the system, so the applier's flush interval and checkpoint cadence run for real.
#[derive(Debug)]
struct OpClock {
    wall: AtomicI64,
    sys: SystemClock,
}

impl Clock for OpClock {
    fn now(&self) -> Timestamp {
        Timestamp::from_unix_nanos(self.wall.load(Ordering::SeqCst))
    }

    fn monotonic(&self) -> MonoInstant {
        self.sys.monotonic()
    }
}

/// Small segments and a fast checkpoint cadence (I-3), so kills land in checkpoints and
/// retirements.
fn real_options(applier: ApplierMode) -> VfsOptions {
    VfsOptions {
        journal: JournalOptions {
            segment_bytes: 16 * 1024,
        },
        checkpoint_bytes: 16 * 1024,
        checkpoint_interval: Duration::from_millis(100),
        applier,
        ..VfsOptions::default()
    }
}

fn prepare(root: &Path) {
    std::fs::create_dir_all(root.join("meta")).unwrap();
    std::fs::create_dir_all(root.join("journal")).unwrap();
    let data = root.join("data");
    std::fs::create_dir_all(&data).unwrap();
    std::fs::set_permissions(&data, std::fs::Permissions::from_mode(0o700)).unwrap();
}

fn open_parts(
    root: &Path,
    clock: Arc<dyn Clock>,
    applier: ApplierMode,
) -> (RealVfs, Arc<RealEngine>) {
    let engine = Arc::new(redb_engine::open(&root.join("meta")).unwrap());
    let journal = FsDir::create(root.join("journal")).unwrap();
    let backend: Arc<dyn IoBackend> =
        Arc::new(BlockingPool::new(BlockingPoolConfig::default()).unwrap());
    let data = Arc::new(NativeData::open(&root.join("data"), DATASET, backend).unwrap());
    let v = Vfs::open(
        Arc::clone(&engine),
        journal,
        data,
        DATASET,
        clock,
        real_options(applier),
    )
    .unwrap();
    (v, engine)
}

fn open_real(root: &Path, clock: Arc<dyn Clock>, applier: ApplierMode) -> RealVfs {
    open_parts(root, clock, applier).0
}

/// Every host data file below `data`: `<lo>/<mid>/<16 hex digits of the id>` (M-5).
fn host_files(data: &Path) -> BTreeMap<InodeId, Vec<u8>> {
    let mut out = BTreeMap::new();
    for lo in std::fs::read_dir(data).unwrap() {
        for mid in std::fs::read_dir(lo.unwrap().path()).unwrap() {
            for file in std::fs::read_dir(mid.unwrap().path()).unwrap() {
                let file = file.unwrap();
                let name = file.file_name().into_string().unwrap();
                let id = InodeId::new(u64::from_str_radix(&name, 16).unwrap()).unwrap();
                out.insert(id, std::fs::read(file.path()).unwrap());
            }
        }
    }
    out
}

// ---------------------------------------------------------------------------------------------
// Operation text format (parent → child)
// ---------------------------------------------------------------------------------------------

fn hex(b: &[u8]) -> String {
    let mut s = String::with_capacity(1 + 2 * b.len());
    s.push('x');
    for x in b {
        let _ = write!(s, "{x:02x}");
    }
    s
}

/// The deterministic bytes of a large planned write (`salt < 251`).
fn pattern(len: usize, salt: u8) -> Vec<u8> {
    (0..len)
        .map(|i| ((i * 31 + usize::from(salt)) % 251) as u8)
        .collect()
}

/// Bytes: `x<hex>`; `z<len>` for an all-zero buffer longer than 64 bytes (the generator's
/// oversized writes, which only exercise the length check); `p<len>:<salt>` for a planned
/// large write.
fn enc_bytes(b: &[u8]) -> String {
    if b.len() > 64 && b.iter().all(|&x| x == 0) {
        format!("z{}", b.len())
    } else if b.len() > 64 && b[0] < 251 && *b == pattern(b.len(), b[0]) {
        format!("p{}:{}", b.len(), b[0])
    } else {
        hex(b)
    }
}

fn dec_bytes(s: &str) -> Vec<u8> {
    if let Some(n) = s.strip_prefix('z') {
        return vec![0; n.parse().unwrap()];
    }
    if let Some(p) = s.strip_prefix('p') {
        let (len, salt) = p.split_once(':').unwrap();
        return pattern(len.parse().unwrap(), salt.parse().unwrap());
    }
    let h = s.strip_prefix('x').unwrap();
    (0..h.len() / 2)
        .map(|i| u8::from_str_radix(&h[2 * i..2 * i + 2], 16).unwrap())
        .collect()
}

fn enc_opt<T>(o: Option<T>, f: impl FnOnce(T) -> String) -> String {
    o.map_or_else(|| "-".to_owned(), f)
}

fn enc_time(t: Timestamp) -> String {
    format!("{}:{}", t.secs(), t.subsec_nanos())
}

fn dec_time(s: &str) -> Timestamp {
    let (a, b) = s.split_once(':').unwrap();
    Timestamp::new(a.parse().unwrap(), b.parse().unwrap()).unwrap()
}

/// The next planned operation: mostly the model's generator, plus large writes (> 4 KiB, a
/// few near `MAX_IO`) and creates of fresh names in the root, so readdir needs several pages
/// over a long run (M-5).
fn plan_op(rng: &mut SeededRng, m: &Model, fresh: &mut u64) -> Op {
    let roll = rng.next_u64().unwrap() % 1000;
    let regular: Vec<(InodeId, u64)> = m
        .all_attrs()
        .into_iter()
        .filter(|a| a.file_type == model::FileType::Regular)
        .map(|a| (a.ino, a.size))
        .collect();
    let files: Vec<InodeId> = regular.iter().map(|&(ino, _)| ino).collect();
    let live: u64 = regular.iter().map(|&(_, size)| size).sum();
    let salt = (rng.next_u64().unwrap() % 251) as u8;
    let class = if rng.next_u64().unwrap().is_multiple_of(2) {
        Durability::Volatile
    } else {
        Durability::LocalDurable
    };
    if live > LIVE_CAP {
        // Over the cap: truncate the largest file (the first one of equal size) to nothing.
        // Deterministic, and it keeps the parent's copies of the model small.
        let mut biggest = regular[0];
        for &(ino, size) in &regular {
            if size > biggest.1 {
                biggest = (ino, size);
            }
        }
        return Op::Setattr {
            ino: biggest.0,
            set: SetAttr {
                size: Some(0),
                mode: None,
                atime: None,
                mtime: None,
            },
        };
    }
    match roll {
        0..=31 if !files.is_empty() => {
            let ino = files[(rng.next_u64().unwrap() % files.len() as u64) as usize];
            let len = if roll < 2 {
                crate::data::MAX_IO - (rng.next_u64().unwrap() % 4096) as usize
            } else {
                4097 + (rng.next_u64().unwrap() % 61_440) as usize
            };
            Op::Write {
                ino,
                offset: rng.next_u64().unwrap() % 70_000,
                data: pattern(len, salt),
                class,
            }
        }
        32..=81 => {
            *fresh += 1;
            Op::Create {
                dir: InodeId::ROOT,
                name: format!("n{fresh}").into_bytes(),
                mode: 0o644,
                uid: 1,
                gid: 1,
            }
        }
        _ => model::generate_op(rng, m),
    }
}

fn encode_op(op: &Op) -> String {
    match op {
        Op::Lookup { dir, name } => format!("L {dir} {}", hex(name)),
        Op::Getattr { ino } => format!("G {ino}"),
        Op::Create {
            dir,
            name,
            mode,
            uid,
            gid,
        } => format!("C {dir} {} {mode} {uid} {gid}", hex(name)),
        Op::Mkdir {
            dir,
            name,
            mode,
            uid,
            gid,
        } => format!("M {dir} {} {mode} {uid} {gid}", hex(name)),
        Op::Read { ino, offset, len } => format!("R {ino} {offset} {len}"),
        Op::Write {
            ino,
            offset,
            data,
            class,
        } => format!("W {ino} {offset} {} {class}", enc_bytes(data)),
        Op::Setattr { ino, set } => format!(
            "S {ino} {} {} {} {}",
            enc_opt(set.size, |v| v.to_string()),
            enc_opt(set.mode, |v| v.to_string()),
            enc_opt(set.atime, enc_time),
            enc_opt(set.mtime, enc_time)
        ),
        Op::Unlink { dir, name } => format!("U {dir} {}", hex(name)),
        Op::Rmdir { dir, name } => format!("D {dir} {}", hex(name)),
        Op::Rename {
            sdir,
            sname,
            ddir,
            dname,
        } => format!("N {sdir} {} {ddir} {}", hex(sname), hex(dname)),
        Op::Readdir { dir, after, limit } => {
            format!("E {dir} {} {limit}", enc_opt(after.as_deref(), hex))
        }
        Op::Sync => "Y".to_owned(),
    }
}

fn decode_op(s: &str) -> Op {
    let f: Vec<&str> = s.split(' ').collect();
    let ino = |i: usize| InodeId::new(f[i].parse().unwrap()).unwrap();
    let num = |i: usize| f[i].parse::<u64>().unwrap();
    let opt = |i: usize| (f[i] != "-").then_some(f[i]);
    match f[0] {
        "L" => Op::Lookup {
            dir: ino(1),
            name: dec_bytes(f[2]),
        },
        "G" => Op::Getattr { ino: ino(1) },
        "C" | "M" => {
            let (dir, name) = (ino(1), dec_bytes(f[2]));
            let (mode, uid, gid) = (num(3) as u32, num(4) as u32, num(5) as u32);
            if f[0] == "C" {
                Op::Create {
                    dir,
                    name,
                    mode,
                    uid,
                    gid,
                }
            } else {
                Op::Mkdir {
                    dir,
                    name,
                    mode,
                    uid,
                    gid,
                }
            }
        }
        "R" => Op::Read {
            ino: ino(1),
            offset: num(2),
            len: num(3) as u32,
        },
        "W" => Op::Write {
            ino: ino(1),
            offset: num(2),
            data: dec_bytes(f[3]),
            class: f[4].parse::<Durability>().unwrap(),
        },
        "S" => Op::Setattr {
            ino: ino(1),
            set: SetAttr {
                size: opt(2).map(|v| v.parse().unwrap()),
                mode: opt(3).map(|v| v.parse().unwrap()),
                atime: opt(4).map(dec_time),
                mtime: opt(5).map(dec_time),
            },
        },
        "U" => Op::Unlink {
            dir: ino(1),
            name: dec_bytes(f[2]),
        },
        "D" => Op::Rmdir {
            dir: ino(1),
            name: dec_bytes(f[2]),
        },
        "N" => Op::Rename {
            sdir: ino(1),
            sname: dec_bytes(f[2]),
            ddir: ino(3),
            dname: dec_bytes(f[4]),
        },
        "E" => Op::Readdir {
            dir: ino(1),
            after: opt(2).map(dec_bytes),
            limit: num(3) as u32,
        },
        "Y" => Op::Sync,
        other => panic!("unknown op tag {other}"),
    }
}

fn outcome_hash(o: &Outcome) -> u64 {
    // FNV-1a over the debug form: equal outcomes, equal hashes.
    let mut h: u64 = 0xcbf2_9ce4_8422_2325;
    for b in format!("{o:?}").bytes() {
        h ^= u64::from(b);
        h = h.wrapping_mul(0x0100_0000_01b3);
    }
    h
}

#[test]
fn op_text_format_round_trips() {
    let mut m = Model::new(&ManualClock::new(START_NANOS));
    let clock = ManualClock::new(START_NANOS);
    let mut rng = SeededRng::new(42);
    let mut fresh = 0;
    for _ in 0..3000 {
        let op = plan_op(&mut rng, &m, &mut fresh);
        assert_eq!(decode_op(&encode_op(&op)), op);
        model::apply(&mut m, &op, &clock);
    }
}

// ---------------------------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------------------------

/// The real stack agrees with the model, across a clean close and an unclean drop.
#[test]
fn real_stack_agrees_with_the_model_and_recovers() {
    let base = std::env::var_os("NEROFS_VFS_KILL_DIR");
    let tmp = match base {
        Some(b) => tempfile::tempdir_in(b).unwrap(),
        None => tempfile::tempdir().unwrap(),
    };
    prepare(tmp.path());
    let clock = Arc::new(ManualClock::new(START_NANOS));
    let dyn_clock: Arc<dyn Clock> = Arc::clone(&clock) as Arc<dyn Clock>;
    let mut m = Model::new(&*clock);
    let v = open_real(tmp.path(), Arc::clone(&dyn_clock), ApplierMode::Thread);
    let mut rng = SeededRng::new(7);
    for step in 0..400 {
        let op = model::generate_op(&mut rng, &m);
        let want = model::apply(&mut m, &op, &*clock);
        assert_eq!(run_vfs(&v, &op), want, "step {step}: {op:?}");
        clock.advance(Duration::from_millis(3));
    }
    assert_eq!(vfs_state(&v).unwrap(), model_state(&m));
    v.close().unwrap();
    let v = open_real(tmp.path(), Arc::clone(&dyn_clock), ApplierMode::Thread);
    assert_eq!(vfs_state(&v).unwrap(), model_state(&m));
    // Unclean: more operations, then drop without close; the journal replays them.
    assert!(m.set_next_inode(InodeId::new(v.next_inode_id().unwrap()).unwrap()));
    for step in 0..100 {
        let op = model::generate_op(&mut rng, &m);
        let want = model::apply(&mut m, &op, &*clock);
        assert_eq!(run_vfs(&v, &op), want, "second run step {step}: {op:?}");
    }
    v.sync().unwrap();
    drop(v);
    let v = open_real(tmp.path(), dyn_clock, ApplierMode::Manual);
    assert_eq!(vfs_state(&v).unwrap(), model_state(&m));
}

/// The child: runs the operations it reads on stdin, forever.
#[test]
fn kill_child() {
    let Some(root) = std::env::var_os(CHILD_ENV) else {
        return;
    };
    let wall: i64 = std::env::var(WALL_ENV).unwrap().parse().unwrap();
    let clock = Arc::new(OpClock {
        wall: AtomicI64::new(wall),
        sys: SystemClock::new(),
    });
    let v = open_real(
        Path::new(&root),
        Arc::clone(&clock) as Arc<dyn Clock>,
        ApplierMode::Thread,
    );
    let mut out = std::io::stdout().lock();
    for line in std::io::stdin().lock().lines() {
        let line = line.unwrap();
        let (head, op) = line.split_once(" | ").unwrap();
        let (n, wall) = head.split_once(' ').unwrap();
        clock.wall.store(wall.parse().unwrap(), Ordering::SeqCst);
        let outcome = run_vfs(&v, &decode_op(op));
        let stats = v.stats();
        writeln!(
            out,
            "DONE {n} {} {} {} {}",
            v.last_lsn().get(),
            outcome_hash(&outcome),
            stats.checkpoints,
            stats.retired_segments
        )
        .unwrap();
        out.flush().unwrap();
    }
    loop {
        std::thread::sleep(Duration::from_secs(1));
    }
}

/// One generated operation with what the model says about it.
struct Planned {
    op: Op,
    wall: i64,
    hash: u64,
    /// A success that acknowledges `local-durable`.
    acks: bool,
}

/// One `DONE` line: operation number, last LSN, outcome hash, checkpoints, retired segments.
type Done = (usize, u64, u64, u64, u64);

#[test]
fn sigkill_then_recover_keeps_every_acknowledged_operation() {
    let iterations = env_count("NEROFS_VFS_KILL_ITERS", 3);
    let mut seed = env_count("NEROFS_VFS_KILL_SEED", 0x1234_5678);
    println!("vfs sigkill: seed {seed:#x}, {iterations} kills");
    let tmp = match std::env::var_os("NEROFS_VFS_KILL_DIR") {
        Some(base) => tempfile::tempdir_in(base).unwrap(),
        None => tempfile::tempdir().unwrap(),
    };
    let root = tmp.path().join("dataset");
    prepare(&root);
    let exe = std::env::current_exe().unwrap();
    let clock = Arc::new(ManualClock::new(START_NANOS));
    let mut model = Model::new(&*clock);
    let mut wall = START_NANOS;
    let mut fresh = 0u64;
    let mut total_done = 0usize;
    let (mut checkpoints, mut retired) = (0u64, 0u64);
    let mut last_acked = Lsn::ZERO;
    let epoch = env_count("NEROFS_VFS_KILL_EPOCH", DEFAULT_EPOCH).max(1);
    let max_rss = env_count("NEROFS_VFS_KILL_MAX_RSS_MIB", DEFAULT_MAX_RSS_MIB);
    let (mut peak_rss, mut epochs, mut live) = (0u64, 1u64, 0u64);
    for iter in 0..iterations {
        if iter > 0 && iter % epoch == 0 {
            // A fresh dataset: the old one, its model and its checkpoints are dropped. The
            // sequence stays deterministic (the seed, the wall clock and the generator carry on).
            std::fs::remove_dir_all(&root).unwrap();
            prepare(&root);
            // The new root is stamped with the wall time at which the next child starts.
            clock.set_wall(wall);
            model = Model::new(&*clock);
            fresh = 0;
            last_acked = Lsn::ZERO;
            epochs += 1;
        }
        let ctx = format!("seed {seed:#x} iteration {iter}");
        let start_wall = wall;
        let mut child = Command::new(&exe)
            .args([
                "vfs::tests::real::kill_child",
                "--exact",
                "--nocapture",
                "--test-threads=1",
            ])
            .env(CHILD_ENV, &root)
            .env(WALL_ENV, start_wall.to_string())
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .spawn()
            .unwrap();
        let mut stdin = child.stdin.take().unwrap();
        // Plan the child's operations with the model while it runs them; the pipe bounds how
        // far planning runs ahead.
        let plan = Arc::new(Mutex::new(Vec::<Planned>::new()));
        let writer = {
            let plan = Arc::clone(&plan);
            let mut plan_model = model.clone();
            let mut rng = SeededRng::new(seed);
            let (mut wall, mut fresh) = (wall, fresh);
            std::thread::spawn(move || {
                let clock = ManualClock::new(wall);
                for n in 0..OPS_PER_CHILD {
                    wall += WALL_STEP;
                    clock.set_wall(wall);
                    let op = plan_op(&mut rng, &plan_model, &mut fresh);
                    let outcome = model::apply(&mut plan_model, &op, &clock);
                    assert_ne!(outcome, Outcome::ModelLimit);
                    let line = format!("{n} {wall} | {}\n", encode_op(&op));
                    plan.lock().unwrap().push(Planned {
                        acks: acks_durably(&op, &outcome),
                        hash: outcome_hash(&outcome),
                        op,
                        wall,
                    });
                    if stdin.write_all(line.as_bytes()).is_err() {
                        break;
                    }
                }
                (wall, fresh)
            })
        };
        let stdout = child.stdout.take().unwrap();
        let done = Arc::new(Mutex::new(Vec::<Done>::new()));
        let reader = {
            let done = Arc::clone(&done);
            std::thread::spawn(move || {
                for line in BufReader::new(stdout).lines().map_while(Result::ok) {
                    // The test harness may print its own text before the first line.
                    let Some(at) = line.find("DONE ") else {
                        continue;
                    };
                    let f: Vec<&str> = line[at..].split(' ').collect();
                    if f.len() == 6 {
                        done.lock().unwrap().push((
                            f[1].parse().unwrap(),
                            f[2].parse().unwrap(),
                            f[3].parse().unwrap(),
                            f[4].parse().unwrap(),
                            f[5].parse().unwrap(),
                        ));
                    }
                }
            })
        };
        seed ^= seed << 13;
        seed ^= seed >> 7;
        seed ^= seed << 17;
        std::thread::sleep(Duration::from_millis(200 + seed % 1500));
        assert!(
            child.try_wait().unwrap().is_none(),
            "{ctx}: child exited early"
        );
        child.kill().unwrap();
        child.wait().unwrap();
        reader.join().unwrap();
        (wall, fresh) = writer.join().unwrap();
        let plan = std::mem::take(&mut *plan.lock().unwrap());
        let done = std::mem::take(&mut *done.lock().unwrap());
        let mut acked = last_acked;
        for (i, &(n, lsn, hash, _, _)) in done.iter().enumerate() {
            assert_eq!(n, i, "{ctx}: operations reported out of order");
            assert_eq!(
                hash, plan[n].hash,
                "{ctx}: outcome of {:?} differs from the model",
                plan[n].op
            );
            if plan[n].acks {
                acked = acked.max(Lsn::new(lsn));
            }
        }
        if let Some(&(_, _, _, c, r)) = done.last() {
            checkpoints += c;
            retired += r;
        }
        // Recover exactly as the server does, and compare.
        let (v, engine) = open_parts(
            &root,
            Arc::clone(&clock) as Arc<dyn Clock>,
            ApplierMode::Manual,
        );
        let end = v.last_lsn();
        assert!(
            end >= acked,
            "{ctx}: acknowledged {acked}, journal ends at {end}"
        );
        let covered = done.iter().take_while(|d| Lsn::new(d.1) <= end).count();
        let state = vfs_state(&v).unwrap();
        let mut candidate = model_after(&model, &plan, covered, &clock);
        let mut matched = covered;
        let mut want = model_state(&candidate);
        if want != state && covered == done.len() && covered < plan.len() {
            // The operation that was running when the kill came may be in the journal.
            clock.set_wall(plan[covered].wall);
            model::apply(&mut candidate, &plan[covered].op, &*clock);
            matched = covered + 1;
            want = model_state(&candidate);
        }
        assert_eq!(
            want,
            state,
            "{ctx}: recovered state (journal end {end}) is not the model after {matched} of {} reported operations",
            done.len()
        );
        drop(state);
        candidate.check_invariants().unwrap();
        // I-2: no id the model handed out (a reader may have seen it) is reissued.
        let next = v.next_inode_id().unwrap();
        assert!(
            next >= model_next(&candidate),
            "{ctx}: next id {next} is below the model's {}",
            model_next(&candidate)
        );
        // M-5: no orphan keys in the engine, and the host files are exactly the live files.
        let (inodes, dirents) = engine_counts(&*engine);
        let entries: usize = want.dirs.values().map(Vec::len).sum();
        assert_eq!(
            inodes,
            want.attrs.len(),
            "{ctx}: orphan or missing inode keys"
        );
        assert_eq!(dirents, entries, "{ctx}: orphan or missing dirent keys");
        assert!(
            host_files(&root.join("data")) == want.files,
            "{ctx}: host data files differ from the model"
        );
        assert!(candidate.set_next_inode(InodeId::new(next).unwrap()));
        v.close().unwrap();
        // The parent's memory is at its highest here: the model, its candidate, both states.
        let rss = rss_mib();
        peak_rss = peak_rss.max(rss);
        assert!(
            rss <= max_rss,
            "{ctx}: the parent holds {rss} MiB, above the {max_rss} MiB bound"
        );
        // History older than this verified point is not needed any more.
        drop(want);
        drop(plan);
        let done_len = done.len();
        drop(done);
        model = candidate;
        last_acked = end;
        total_done += done_len;
        live = live_bytes(&model);
        let kills = iter + 1;
        if kills % PROGRESS_EVERY == 0 {
            eprintln!(
                "vfs sigkill: {kills} kills, {total_done} operations checked, {checkpoints} checkpoints, {retired} retirements, {live} live bytes, {} MiB resident (peak {peak_rss}), dataset {epochs}",
                rss_mib()
            );
        }
    }
    let dir_entries = model.dir_entries(InodeId::ROOT).map_or(0, |e| e.len());
    println!(
        "vfs sigkill: {iterations} kills, {total_done} operations reported, last journal end {last_acked}, {checkpoints} checkpoints and {retired} segment retirements in the children, {dir_entries} root entries, {live} live bytes, {epochs} datasets, peak {peak_rss} MiB resident"
    );
    if iterations > 0 {
        assert!(checkpoints > 0, "no checkpoint ran in any child");
        assert!(retired > 0, "no segment was retired in any child");
    }
}

/// The model after the first `count` planned operations.
fn model_after(start: &Model, plan: &[Planned], count: usize, clock: &ManualClock) -> Model {
    let mut m = start.clone();
    for p in plan.iter().take(count) {
        clock.set_wall(p.wall);
        model::apply(&mut m, &p.op, clock);
    }
    m
}
