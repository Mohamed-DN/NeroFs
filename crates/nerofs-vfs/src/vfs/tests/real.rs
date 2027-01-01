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
//! `NEROFS_VFS_KILL_MAX_RSS_MIB` (default 1024; the parent's VmHWM is about 565 MiB for 67 MB of
//! live data, see the memory notes at the loop). The parent is a process with that one test, so that
//! tests running beside it do not count. One run uses one disk; the lab run of
//! step 1.5's G4 is three runs, one per ext4 disk of R-P-2, for example:
//!
//! ```text
//! for d in /mnt/disk1 /mnt/disk2 /mnt/disk3; do
//!   NEROFS_VFS_KILL_ITERS=3400 NEROFS_VFS_KILL_DIR=$d \
//!     cargo test --release -p nerofs-vfs --lib vfs::tests::real::sigkill -- --nocapture
//! done
//! ```
//!
//! # Three directories and power cuts (`WP-1.6.md` §4, R-1.6-3, R-1.6-4)
//!
//! `NEROFS_VFS_KILL_JOURNAL_DIR`, `NEROFS_VFS_KILL_META_DIR` and `NEROFS_VFS_KILL_DATA_DIR` put
//! the journal, the metadata engine and the data plane under three directories (each falls back
//! to `NEROFS_VFS_KILL_DIR`); the store directories, and the removal of the previous dataset at
//! each new epoch, are synced before a child starts.
//!
//! With `NEROFS_VFS_CUT_CMD` and `NEROFS_VFS_RESTORE_CMD` both set (each run with `sh -c`; a
//! non-zero exit fails the test with its output), each kill becomes a power cut, at the same
//! random moment: the parent stops the child (`SIGSTOP`, then waits until the stop is under way:
//! every thread stopped or in uninterruptible sleep, so none runs user code), runs the cut command
//! (all three devices start dropping writes; the command gets the cut number in
//! `NEROFS_VFS_CUT_INDEX`), SIGKILLs the child, runs the restore command (unmount, normal
//! tables, mount: the page cache is gone) and then recovers and checks as above. The child, the
//! generator and the checks are shared with the kill mode:
//!
//! - Every reported `DONE` line counts as an acknowledgement, exactly as in the kill mode. A
//!   stopped child runs no user code, so each line it wrote followed a sync that completed
//!   before the cut started; a sync the cut catches returns only after the devices drop writes,
//!   and the stop takes effect at its return, before any report. A sync still in flight when
//!   the child is stopped is not waited for, so the cut can land in the middle of it (torn
//!   journal tails, half-done checkpoints and retirements).
//! - The prefix check needs no change: the recovered journal is a prefix of the records, so the
//!   recovered state is the model after the reported operations whose LSN it covers, or after
//!   all of them plus the one running at the stop (a cut can lose reported `volatile` writes,
//!   where a kill loses none, because the page cache survives a kill).
//! - The inode-id check (I-2) relies on every id-allocating operation (`create`, `mkdir`)
//!   acknowledging `local-durable`, so every reported id is covered by the recovered journal.
//!   A weaker-class create would need the check against every id handed out.
//! - The run asserts that the three store directories are on three distinct file systems, none
//!   of them the system temporary directory's; before each cut it writes an unsynced canary
//!   file on each of the three file systems, and fails if more than a tenth of them survive the
//!   cuts, so a cut that does not drop the page cache cannot pass as one. On a failure the
//!   dataset is kept on the stores for inspection.
//!
//! `tools/crash/power-cut.sh` sets up three dm-flakey devices and runs this test in that mode;
//! each cut prints one `vfs power cut` line (timings, reported, recovered and lost operations).
//!
//! # Write errors (`T-K3`, `WP-2.5b.md` §10.3, `B-P2-06`)
//!
//! `error_writes_latch_then_recover_keeps_every_acknowledged_operation` runs the stack in this
//! process while one of the three devices fails every write. It takes its commands from
//! `tools/crash/power-cut.sh --error-writes` (the contract is in `tools/crash/README.md`) and does
//! nothing without them.
//!
//! With the feature `io-uring` and `NEROFS_VFS_IO_BACKEND=uring`, the real stack (parent and child)
//! uses the io_uring backend instead of the blocking pool (WP-1.7b).

use std::collections::{BTreeMap, BTreeSet};
use std::ffi::OsString;
use std::fmt::Write as _;
use std::io::{BufRead, BufReader, Write};
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::atomic::{AtomicI64, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use nerofs_core::durability::Durability;
use nerofs_core::id::{InodeId, Lsn};
use nerofs_core::principal::{AccessMask, Principal};
use nerofs_core::rand::{Rng, SeededRng};
use nerofs_core::time::{Clock, ManualClock, MonoInstant, SystemClock, Timestamp};
use nerofs_journal::JournalOptions;
use nerofs_journal::dir::FsDir;
use nerofs_journal::watermark::MARK_NAME;
use nerofs_metadata::batch::BatchEngine;
use nerofs_metadata::redb_engine::{self, RedbBackend};
use nerofs_storage::{BlockingPool, BlockingPoolConfig, IoBackend};

use super::crash::model_next;
use super::{
    DATASET, START_NANOS, State, acks_durably, engine_counts, env_count, model_state, run_vfs,
    vfs_state,
};
use crate::data::DataStore as _;
use crate::data_native::NativeData;
use crate::model::{self, Call, Model, Op, Outcome, SetAttr, SetTime};
use crate::vfs::{ApplierMode, FailureCause, Vfs, VfsOptions};

type RealEngine = BatchEngine<RedbBackend>;
pub(super) type RealVfs = Vfs<RealEngine, FsDir, NativeData>;

const CHILD_JOURNAL_ENV: &str = "NEROFS_VFS_KILL_CHILD_JOURNAL";
const CHILD_META_ENV: &str = "NEROFS_VFS_KILL_CHILD_META";
const CHILD_DATA_ENV: &str = "NEROFS_VFS_KILL_CHILD_DATA";
/// Store directories of the kill loop; each falls back to `NEROFS_VFS_KILL_DIR`.
const JOURNAL_DIR_ENV: &str = "NEROFS_VFS_KILL_JOURNAL_DIR";
const META_DIR_ENV: &str = "NEROFS_VFS_KILL_META_DIR";
const DATA_DIR_ENV: &str = "NEROFS_VFS_KILL_DATA_DIR";
/// Power-cut mode: both commands set (run with `sh -c`).
const CUT_ENV: &str = "NEROFS_VFS_CUT_CMD";
const RESTORE_ENV: &str = "NEROFS_VFS_RESTORE_CMD";
/// The cut number, passed to both commands (the cut helper derives its suspend order from it).
const CUT_INDEX_ENV: &str = "NEROFS_VFS_CUT_INDEX";
/// Written, never synced, on each store's file system just before each cut; a cut that reaches
/// the page cache drops it.
const CANARY: &str = "power-cut-canary";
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
/// Set in the process that runs one kill test alone.
const ALONE_ENV: &str = "NEROFS_VFS_KILL_ALONE";
/// A progress line on stderr every this many kills.
const PROGRESS_EVERY: u64 = 100;

/// A figure of `/proc/self/status` in MiB (`VmRSS`: now; `VmHWM`: the highest so far).
fn status_mib(key: &str) -> u64 {
    let status = std::fs::read_to_string("/proc/self/status").unwrap();
    let kib: u64 = status
        .lines()
        .find_map(|l| l.strip_prefix(key))
        .and_then(|v| v.trim().strip_suffix("kB"))
        .and_then(|v| v.trim().parse().ok())
        .unwrap_or_else(|| panic!("{key} in /proc/self/status"));
    kib / 1024
}

/// The parent's resident set size in MiB (`VmRSS`).
fn rss_mib() -> u64 {
    status_mib("VmRSS:")
}

/// The parent's peak resident set size in MiB so far (`VmHWM`, the true high-water mark).
fn hwm_mib() -> u64 {
    status_mib("VmHWM:")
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
        checkpoint_records: 30,
        max_pending_records: 50,
        checkpoint_interval: Duration::from_millis(100),
        applier,
        ..VfsOptions::default()
    }
}

/// Where the three stores of one dataset live: under one directory (`under`) or on three.
#[derive(Debug, Clone)]
struct Layout {
    journal: PathBuf,
    meta: PathBuf,
    data: PathBuf,
}

impl Layout {
    fn under(root: &Path) -> Self {
        Self {
            journal: root.join("journal"),
            meta: root.join("meta"),
            data: root.join("data"),
        }
    }

    fn dirs(&self) -> [&Path; 3] {
        [&self.journal, &self.meta, &self.data]
    }
}

/// `fsync` of a directory, so the creates and removes of its entries survive a power cut.
fn sync_dir(dir: &Path) {
    std::fs::File::open(dir).unwrap().sync_all().unwrap();
}

/// Creates the three store directories and makes them durable, together with the removal of
/// an older dataset under the same names: each directory, its parent, the harness's tempdir and
/// the directory holding the tempdir are synced, so a power cut neither loses the new
/// directories nor brings back the old dataset.
fn prepare(layout: &Layout) {
    for dir in layout.dirs() {
        std::fs::create_dir_all(dir).unwrap();
    }
    std::fs::set_permissions(&layout.data, std::fs::Permissions::from_mode(0o700)).unwrap();
    for dir in layout.dirs() {
        for d in dir.ancestors().take(4) {
            sync_dir(d);
        }
    }
}

fn clock_at(wall: i64) -> Arc<ManualClock> {
    Arc::new(ManualClock::new(wall))
}

/// Creates the dataset and turns quota accounting on.
fn count_quotas(layout: &Layout, clock: &Arc<ManualClock>) {
    let clock = Arc::clone(clock) as Arc<dyn Clock>;
    let v = open_real(layout, clock, ApplierMode::Manual);
    v.set_quota_accounting(true).unwrap();
    v.close().unwrap();
}

/// The I/O backend of the real stack: the blocking pool, or with `NEROFS_VFS_IO_BACKEND=uring`
/// (feature `io-uring`) the io_uring backend (WP-1.7b). The child inherits the variable.
fn io_backend() -> Arc<dyn IoBackend> {
    #[cfg(feature = "io-uring")]
    if std::env::var("NEROFS_VFS_IO_BACKEND").as_deref() == Ok("uring") {
        return Arc::new(
            nerofs_storage::UringBackend::new(nerofs_storage::UringConfig::default()).unwrap(),
        );
    }
    Arc::new(BlockingPool::new(BlockingPoolConfig::default()).unwrap())
}

fn open_parts(
    layout: &Layout,
    clock: Arc<dyn Clock>,
    applier: ApplierMode,
) -> (RealVfs, Arc<RealEngine>) {
    open_with(layout, clock, real_options(applier))
}

fn open_with(
    layout: &Layout,
    clock: Arc<dyn Clock>,
    options: VfsOptions,
) -> (RealVfs, Arc<RealEngine>) {
    let engine = Arc::new(redb_engine::open(&layout.meta).unwrap());
    let journal = FsDir::create(layout.journal.clone()).unwrap();
    let backend = io_backend();
    let data = Arc::new(NativeData::open(&layout.data, DATASET, backend).unwrap());
    let v = Vfs::open(Arc::clone(&engine), journal, data, DATASET, clock, options).unwrap();
    (v, engine)
}

/// A dataset in `root`, made if there is none.
pub(super) fn open_at(root: &Path, clock: Arc<dyn Clock>, options: VfsOptions) -> RealVfs {
    let layout = Layout::under(root);
    if !layout.data.exists() {
        prepare(&layout);
    }
    open_with(&layout, clock, options).0
}

fn open_real(layout: &Layout, clock: Arc<dyn Clock>, applier: ApplierMode) -> RealVfs {
    open_parts(layout, clock, applier).0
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

/// Byte `i` of the deterministic bytes of a large planned write (`salt < 251`).
fn pattern_byte(i: usize, salt: u8) -> u8 {
    ((i * 31 + usize::from(salt)) % 251) as u8
}

/// The deterministic bytes of a large planned write (`salt < 251`).
fn pattern(len: usize, salt: u8) -> Vec<u8> {
    (0..len).map(|i| pattern_byte(i, salt)).collect()
}

/// Bytes: `x<hex>`; `z<len>` for an all-zero buffer longer than 64 bytes (the generator's
/// oversized writes, which only exercise the length check); `p<len>:<salt>` for a planned
/// large write.
fn enc_bytes(b: &[u8]) -> String {
    match bytes_kind(b) {
        BytesKind::Zeros => format!("z{}", b.len()),
        BytesKind::Pattern(salt) => format!("p{}:{salt}", b.len()),
        BytesKind::Plain => hex(b),
    }
}

/// How a write's bytes travel (to the child and in the parent's plan).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum BytesKind {
    /// More than 64 bytes, all zero.
    Zeros,
    /// More than 64 bytes, equal to `pattern(len, salt)`.
    Pattern(u8),
    Plain,
}

/// Classifies `b` without allocating (the encoder and the parent's plan share it, so the plan
/// keeps exactly the form the child receives).
fn bytes_kind(b: &[u8]) -> BytesKind {
    if b.len() <= 64 {
        return BytesKind::Plain;
    }
    if b.iter().all(|&x| x == 0) {
        return BytesKind::Zeros;
    }
    let salt = b[0];
    if salt < 251
        && b.iter()
            .enumerate()
            .all(|(i, &x)| x == pattern_byte(i, salt))
    {
        return BytesKind::Pattern(salt);
    }
    BytesKind::Plain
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

fn enc_set_time(t: SetTime) -> String {
    match t {
        SetTime::Now => "now".to_owned(),
        SetTime::At(t) => enc_time(t),
    }
}

fn dec_set_time(s: &str) -> SetTime {
    if s == "now" {
        SetTime::Now
    } else {
        SetTime::At(dec_time(s))
    }
}

fn root_call(op: Op) -> Call {
    Call {
        who: Principal::root(),
        op,
    }
}

/// The next planned call: mostly the model's generator, plus large writes (> 4 KiB, a few near
/// `MAX_IO`) and creates of fresh names in the root, both as root, so readdir needs several
/// pages over a long run (M-5).
fn plan_op(rng: &mut SeededRng, m: &Model, fresh: &mut u64) -> Call {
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
        return root_call(Op::Setattr {
            ino: biggest.0,
            set: SetAttr {
                size: Some(0),
                ..SetAttr::default()
            },
        });
    }
    match roll {
        0..=31 if !files.is_empty() => {
            let ino = files[(rng.next_u64().unwrap() % files.len() as u64) as usize];
            let len = if roll < 2 {
                crate::data::MAX_IO - (rng.next_u64().unwrap() % 4096) as usize
            } else {
                4097 + (rng.next_u64().unwrap() % 61_440) as usize
            };
            root_call(Op::Write {
                ino,
                offset: rng.next_u64().unwrap() % 70_000,
                data: pattern(len, salt),
                class,
            })
        }
        32..=81 => {
            *fresh += 1;
            root_call(Op::Create {
                dir: InodeId::ROOT,
                name: format!("n{fresh}").into_bytes(),
                mode: 0o644,
            })
        }
        _ => model::generate_call(rng, m),
    }
}

fn encode_who(p: &Principal) -> String {
    let groups = if p.groups().is_empty() {
        "-".to_owned()
    } else {
        p.groups()
            .iter()
            .map(u32::to_string)
            .collect::<Vec<_>>()
            .join(",")
    };
    format!("{} {} {groups}", p.uid(), p.gid())
}

fn encode_op(call: &Call) -> String {
    let who = encode_who(&call.who);
    let op = match &call.op {
        Op::Lookup { dir, name } => format!("L {dir} {}", hex(name)),
        Op::Getattr { ino } => format!("G {ino}"),
        Op::Access { ino, mask } => format!("A {ino} {}", mask.bits()),
        Op::Create { dir, name, mode } => format!("C {dir} {} {mode}", hex(name)),
        Op::Mkdir { dir, name, mode } => format!("M {dir} {} {mode}", hex(name)),
        Op::CreateExcl {
            dir,
            name,
            mode,
            verifier,
        } => format!("X {dir} {} {mode} {}", hex(name), hex(verifier)),
        Op::Symlink { dir, name, target } => {
            format!("K {dir} {} {}", hex(name), hex(target))
        }
        Op::Readlink { ino } => format!("P {ino}"),
        Op::Link { ino, dir, name } => format!("H {ino} {dir} {}", hex(name)),
        Op::Read { ino, offset, len } => format!("R {ino} {offset} {len}"),
        Op::Write {
            ino,
            offset,
            data,
            class,
        } => format!("W {ino} {offset} {} {class}", enc_bytes(data)),
        Op::Setattr { ino, set } => format!(
            "S {ino} {} {} {} {} {} {}",
            enc_opt(set.size, |v| v.to_string()),
            enc_opt(set.mode, |v| v.to_string()),
            enc_opt(set.uid, |v| v.to_string()),
            enc_opt(set.gid, |v| v.to_string()),
            enc_opt(set.atime, enc_set_time),
            enc_opt(set.mtime, enc_set_time)
        ),
        Op::Unlink { dir, name } => format!("U {dir} {}", hex(name)),
        Op::Rmdir { dir, name } => format!("D {dir} {}", hex(name)),
        Op::Rename {
            sdir,
            sname,
            ddir,
            dname,
        } => format!("N {sdir} {} {ddir} {}", hex(sname), hex(dname)),
        Op::Readdir {
            dir,
            cookie,
            verifier,
            limit,
        } => format!("E {dir} {cookie} {verifier} {limit}"),
        Op::Sync => "Y".to_owned(),
    };
    format!("{who} {op}")
}

fn decode_op(s: &str) -> Call {
    let all: Vec<&str> = s.split(' ').collect();
    let groups: Vec<u32> = if all[2] == "-" {
        Vec::new()
    } else {
        all[2].split(',').map(|g| g.parse().unwrap()).collect()
    };
    let who = Principal::new(all[0].parse().unwrap(), all[1].parse().unwrap(), &groups).unwrap();
    let f = &all[3..];
    let ino = |i: usize| InodeId::new(f[i].parse().unwrap()).unwrap();
    let num = |i: usize| f[i].parse::<u64>().unwrap();
    let opt = |i: usize| (f[i] != "-").then_some(f[i]);
    let op = match f[0] {
        "L" => Op::Lookup {
            dir: ino(1),
            name: dec_bytes(f[2]),
        },
        "G" => Op::Getattr { ino: ino(1) },
        "A" => Op::Access {
            ino: ino(1),
            mask: AccessMask::from_bits(num(2) as u32),
        },
        "C" => Op::Create {
            dir: ino(1),
            name: dec_bytes(f[2]),
            mode: num(3) as u32,
        },
        "M" => Op::Mkdir {
            dir: ino(1),
            name: dec_bytes(f[2]),
            mode: num(3) as u32,
        },
        "X" => Op::CreateExcl {
            dir: ino(1),
            name: dec_bytes(f[2]),
            mode: num(3) as u32,
            verifier: dec_bytes(f[4]).try_into().unwrap(),
        },
        "K" => Op::Symlink {
            dir: ino(1),
            name: dec_bytes(f[2]),
            target: dec_bytes(f[3]),
        },
        "P" => Op::Readlink { ino: ino(1) },
        "H" => Op::Link {
            ino: ino(1),
            dir: ino(2),
            name: dec_bytes(f[3]),
        },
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
                uid: opt(4).map(|v| v.parse().unwrap()),
                gid: opt(5).map(|v| v.parse().unwrap()),
                atime: opt(6).map(dec_set_time),
                mtime: opt(7).map(dec_set_time),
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
            cookie: num(2),
            verifier: num(3),
            limit: num(4) as u32,
        },
        "Y" => Op::Sync,
        other => panic!("unknown op tag {other}"),
    };
    Call { who, op }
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
    let layout = Layout::under(tmp.path());
    prepare(&layout);
    let clock = Arc::new(ManualClock::new(START_NANOS));
    let dyn_clock: Arc<dyn Clock> = Arc::clone(&clock) as Arc<dyn Clock>;
    let mut m = Model::new(&*clock);
    let v = open_real(&layout, Arc::clone(&dyn_clock), ApplierMode::Thread);
    let mut rng = SeededRng::new(7);
    for step in 0..400 {
        let op = model::generate_call(&mut rng, &m);
        let want = model::apply(&mut m, &op, &*clock);
        assert_eq!(run_vfs(&v, &op), want, "step {step}: {op:?}");
        clock.advance(Duration::from_millis(3));
    }
    assert_eq!(vfs_state(&v).unwrap(), model_state(&m));
    v.close().unwrap();
    let v = open_real(&layout, Arc::clone(&dyn_clock), ApplierMode::Thread);
    assert_eq!(vfs_state(&v).unwrap(), model_state(&m));
    // Unclean: more operations, then drop without close; the journal replays them.
    assert!(m.set_next_inode(InodeId::new(v.next_inode_id().unwrap()).unwrap()));
    for step in 0..100 {
        let op = model::generate_call(&mut rng, &m);
        let want = model::apply(&mut m, &op, &*clock);
        assert_eq!(run_vfs(&v, &op), want, "second run step {step}: {op:?}");
    }
    v.sync().unwrap();
    drop(v);
    let v = open_real(&layout, dyn_clock, ApplierMode::Manual);
    assert_eq!(vfs_state(&v).unwrap(), model_state(&m));
}

/// Metadata reads share a transaction between commits. While the applier commits and prunes the
/// overlay all the time, nobody may see a state older than a change that was already confirmed to
/// anyone, and the pages of old states must be used again. `NEROFS_VFS_READ_ROUNDS` sets the length.
#[test]
fn no_reader_sees_a_state_older_than_a_confirmed_change() {
    /// A writer that ends, also by a failed check, lets the readers end.
    struct Running<'a>(&'a AtomicU64);
    impl Drop for Running<'_> {
        fn drop(&mut self) {
            self.0.fetch_sub(1, Ordering::SeqCst);
        }
    }
    const WRITERS: usize = 4;
    let rounds = env_count("NEROFS_VFS_READ_ROUNDS", 1000);
    let tmp = match std::env::var_os("NEROFS_VFS_KILL_DIR") {
        Some(b) => tempfile::tempdir_in(b).unwrap(),
        None => tempfile::tempdir().unwrap(),
    };
    let layout = Layout::under(tmp.path());
    prepare(&layout);
    let options = VfsOptions {
        checkpoint_interval: Duration::from_millis(5),
        ..real_options(ApplierMode::Thread)
    };
    let (v, _engine) = open_with(&layout, Arc::new(SystemClock::new()), options);
    let su = Principal::root();
    let file_len = || {
        std::fs::metadata(layout.meta.join(redb_engine::FILE_NAME))
            .unwrap()
            .len()
    };
    let dirs: Vec<InodeId> = (0..WRITERS)
        .map(|w| {
            let name = format!("d{w}");
            v.mkdir(&su, InodeId::ROOT, name.as_bytes(), 0o755)
                .unwrap()
                .ino
        })
        .collect();
    let grown: Vec<(InodeId, AtomicU64)> = dirs
        .iter()
        .map(|&d| {
            let ino = v.create(&su, d, b"grows", 0o644).unwrap().ino;
            (ino, AtomicU64::new(0))
        })
        .collect();
    let running = AtomicU64::new(WRITERS as u64);
    let reads = AtomicU64::new(0);
    std::thread::scope(|s| {
        for (&dir, (grows, size)) in dirs.iter().zip(&grown) {
            let (v, su, running) = (&v, &su, &running);
            s.spawn(move || {
                let _running = Running(running);
                let missing = |name: &[u8]| {
                    let e = v.lookup(su, dir, name).unwrap_err();
                    assert_eq!(e.kind(), nerofs_core::ErrorKind::NotFound);
                };
                for n in 1..=rounds {
                    let ino = v.create(su, dir, b"a", 0o644).unwrap().ino;
                    assert_eq!(v.lookup(su, dir, b"a").unwrap().ino, ino, "round {n}");
                    v.write(su, *grows, n - 1, b"x", Durability::Volatile)
                        .unwrap();
                    size.store(n, Ordering::SeqCst);
                    v.rename(su, dir, b"a", dir, b"b").unwrap();
                    missing(b"a");
                    assert_eq!(v.lookup(su, dir, b"b").unwrap().ino, ino, "round {n}");
                    v.unlink(su, dir, b"b").unwrap();
                    missing(b"b");
                }
            });
        }
        for r in 0..3 {
            let (v, grown, running, reads) = (&v, &grown, &running, &reads);
            s.spawn(move || {
                let mut last = [0; WRITERS];
                let mut turn = r;
                while running.load(Ordering::SeqCst) > 0 {
                    turn = (turn + 1) % WRITERS;
                    let (ino, size) = &grown[turn];
                    let confirmed = size.load(Ordering::SeqCst).max(last[turn]);
                    let seen = v.getattr(*ino).unwrap().size;
                    assert!(seen >= confirmed, "{seen} bytes after {confirmed}");
                    last[turn] = seen;
                    reads.fetch_add(1, Ordering::Relaxed);
                }
            });
        }
    });
    let counters = v.stats();
    println!(
        "{} reads beside {} checkpoints, metadata file {} KiB",
        reads.into_inner(),
        counters.checkpoints,
        file_len() / 1024
    );
    assert!(counters.checkpoints > 5, "too few commits to test anything");
    // The live rows need a few pages; without reuse every checkpoint would add some.
    assert!(file_len() < 16 << 20, "the metadata file grew");
    v.close().unwrap();
}

/// A dataset that counts usage lost its metadata. A complete journal builds it again, counters
/// included; one that lost its end is refused, because the check looks inside CHARGED records.
#[test]
fn lost_metadata_is_rebuilt_with_the_usage_or_refused() {
    for cut in [0, 1, 300] {
        let tmp = tempfile::tempdir().unwrap();
        let layout = Layout::under(tmp.path());
        prepare(&layout);
        let clock = || clock_at(START_NANOS) as Arc<dyn Clock>;
        let su = Principal::root();
        let v = open_real(&layout, clock(), ApplierMode::Manual);
        v.set_quota_accounting(true).unwrap();
        for n in 0..8u8 {
            let name = [b'f', b'0' + n];
            let f = v.create(&su, InodeId::ROOT, &name, 0o644).unwrap().ino;
            v.write(&su, f, 0, &[n; 100], Durability::LocalDurable)
                .unwrap();
        }
        v.unlink(&su, InodeId::ROOT, b"f0").unwrap();
        v.rename(&su, InodeId::ROOT, b"f1", InodeId::ROOT, b"f2")
            .unwrap();
        let last = v.lookup(&su, InodeId::ROOT, b"f7").unwrap().ino;
        v.write(&su, last, 100, &[9; 100], Durability::LocalDurable)
            .unwrap();
        // The files are written, but the journal is not retired.
        crate::vfs::applier::run_steps(&v.inner, true).unwrap();
        let usage = v.list_quotas(None, 100).unwrap();
        drop(v);

        std::fs::remove_dir_all(&layout.meta).unwrap();
        std::fs::create_dir(&layout.meta).unwrap();
        let mut segments: Vec<_> = std::fs::read_dir(&layout.journal)
            .unwrap()
            .map(|e| e.unwrap().path())
            .filter(|p| !p.ends_with(MARK_NAME))
            .collect();
        segments.sort();
        // Without the durable mark, which would refuse a journal that lost its end first.
        std::fs::remove_file(layout.journal.join(MARK_NAME)).unwrap();
        let end = segments.last().unwrap();
        let bytes = std::fs::read(end).unwrap();
        std::fs::write(end, &bytes[..bytes.len() - cut]).unwrap();

        let options = VfsOptions {
            allow_create: false,
            ..real_options(ApplierMode::Manual)
        };
        let engine = Arc::new(redb_engine::open(&layout.meta).unwrap());
        let journal = FsDir::create(layout.journal.clone()).unwrap();
        let data = NativeData::open(&layout.data, DATASET, io_backend()).unwrap();
        let opened = Vfs::open(engine, journal, Arc::new(data), DATASET, clock(), options);
        if cut == 0 {
            let v = opened.unwrap();
            assert_eq!(v.list_quotas(None, 100).unwrap(), usage);
            assert_eq!(v.verify_quotas().unwrap(), []);
            v.close().unwrap();
        } else {
            let e = opened.map(drop).unwrap_err();
            assert_eq!(e.kind(), nerofs_core::ErrorKind::Corrupt, "{cut}: {e}");
        }
    }
}

/// R-1.8-6: a size or write end above what the host file system takes is refused before it is
/// logged, so the dataset stays healthy and reopens (ext4 with 4 KiB blocks caps a file at
/// 16 TiB; on a file system with no limit below `MAX_FILE_SIZE` there is nothing to refuse and
/// the test says so and returns; `NEROFS_VFS_KILL_DIR` points it at the disk to test).
#[test]
fn a_size_above_the_host_limit_is_refused_and_the_dataset_stays_healthy() {
    let tmp = match std::env::var_os("NEROFS_VFS_KILL_DIR") {
        Some(b) => tempfile::tempdir_in(b).unwrap(),
        None => tempfile::tempdir().unwrap(),
    };
    let layout = Layout::under(tmp.path());
    prepare(&layout);
    let host_max = NativeData::open(&layout.data, DATASET, io_backend())
        .unwrap()
        .max_file_size();
    eprintln!("host maximum file size: {host_max}");
    if host_max >= crate::record::MAX_FILE_SIZE {
        eprintln!("no host limit below MAX_FILE_SIZE here: nothing to refuse, skipped");
        return;
    }
    let clock = Arc::new(ManualClock::new(START_NANOS));
    let dyn_clock: Arc<dyn Clock> = Arc::clone(&clock) as Arc<dyn Clock>;
    let v = open_real(&layout, Arc::clone(&dyn_clock), ApplierMode::Thread);
    let f = v
        .create(&Principal::root(), InodeId::ROOT, b"f", 0o644)
        .unwrap()
        .ino;
    v.write(
        &Principal::root(),
        f,
        0,
        b"before",
        Durability::LocalDurable,
    )
    .unwrap();
    let last = v.last_lsn();
    let grow = crate::vfs::SetAttr {
        size: Some(host_max + 1),
        ..crate::vfs::SetAttr::default()
    };
    assert_eq!(
        v.setattr(&Principal::root(), f, grow).unwrap_err().kind(),
        nerofs_core::ErrorKind::FileTooLarge
    );
    for class in [Durability::Volatile, Durability::LocalDurable] {
        assert_eq!(
            v.write(&Principal::root(), f, host_max, b"x", class)
                .unwrap_err()
                .kind(),
            nerofs_core::ErrorKind::FileTooLarge
        );
    }
    assert_eq!(v.last_lsn(), last, "nothing was logged");
    // The largest accepted size is applied by the host (sparse), and the dataset stays healthy.
    let top = crate::vfs::SetAttr {
        size: Some(host_max),
        ..crate::vfs::SetAttr::default()
    };
    assert_eq!(
        v.setattr(&Principal::root(), f, top).unwrap().size,
        host_max
    );
    v.setattr(
        &Principal::root(),
        f,
        crate::vfs::SetAttr {
            size: Some(6),
            ..crate::vfs::SetAttr::default()
        },
    )
    .unwrap();
    v.write(
        &Principal::root(),
        f,
        6,
        b"-after",
        Durability::LocalDurable,
    )
    .unwrap();
    v.sync().unwrap();
    for _ in 0..500 {
        if v.applied_lsn().unwrap() == v.last_lsn() {
            break;
        }
        std::thread::sleep(Duration::from_millis(10));
    }
    assert!(v.failures().is_empty(), "{:?}", v.failures());
    v.close().unwrap();
    let v = open_real(&layout, dyn_clock, ApplierMode::Manual);
    assert!(v.failures().is_empty());
    assert_eq!(
        v.read(&Principal::root(), f, 0, 100).unwrap(),
        b"before-after"
    );
}

/// The child: runs the operations it reads on stdin, forever.
#[test]
fn kill_child() {
    let Some(journal) = std::env::var_os(CHILD_JOURNAL_ENV) else {
        return;
    };
    let layout = Layout {
        journal: journal.into(),
        meta: std::env::var_os(CHILD_META_ENV).unwrap().into(),
        data: std::env::var_os(CHILD_DATA_ENV).unwrap().into(),
    };
    let wall: i64 = std::env::var(WALL_ENV).unwrap().parse().unwrap();
    let clock = Arc::new(OpClock {
        wall: AtomicI64::new(wall),
        sys: SystemClock::new(),
    });
    let v = open_real(
        &layout,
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

/// A planned operation as the parent keeps it until the iteration is verified. A large write
/// would hold up to `MAX_IO` bytes per operation (hundreds of MiB for the thousands of
/// operations planned ahead of one child), so a write whose bytes are the deterministic
/// pattern, or all zeros, is kept as its parameters; [`StoredOp::op`] rebuilds exactly the same
/// [`Call`] (the bytes are compared when the operation is stored).
enum StoredOp {
    Plain(Call),
    Pattern {
        who: nerofs_core::principal::Principal,
        ino: InodeId,
        offset: u64,
        len: usize,
        salt: u8,
        class: Durability,
    },
    Zeros {
        who: nerofs_core::principal::Principal,
        ino: InodeId,
        offset: u64,
        len: usize,
        class: Durability,
    },
}

impl StoredOp {
    fn new(call: Call) -> Self {
        if let Op::Write {
            ino,
            offset,
            data,
            class,
        } = &call.op
        {
            let (ino, offset, class, len) = (*ino, *offset, *class, data.len());
            match bytes_kind(data) {
                BytesKind::Zeros => {
                    return Self::Zeros {
                        who: call.who,
                        ino,
                        offset,
                        len,
                        class,
                    };
                }
                BytesKind::Pattern(salt) => {
                    return Self::Pattern {
                        who: call.who,
                        ino,
                        offset,
                        len,
                        salt,
                        class,
                    };
                }
                BytesKind::Plain => {}
            }
        }
        Self::Plain(call)
    }

    /// The call, with its bytes rebuilt.
    fn op(&self) -> Call {
        match self {
            Self::Plain(call) => call.clone(),
            Self::Pattern {
                who,
                ino,
                offset,
                len,
                salt,
                class,
            } => Call {
                who: who.clone(),
                op: Op::Write {
                    ino: *ino,
                    offset: *offset,
                    data: pattern(*len, *salt),
                    class: *class,
                },
            },
            Self::Zeros {
                who,
                ino,
                offset,
                len,
                class,
            } => Call {
                who: who.clone(),
                op: Op::Write {
                    ino: *ino,
                    offset: *offset,
                    data: vec![0; *len],
                    class: *class,
                },
            },
        }
    }
}

/// One generated operation with what the model says about it.
struct Planned {
    op: StoredOp,
    wall: i64,
    hash: u64,
    /// A success that acknowledges `local-durable`.
    acks: bool,
}

/// One `DONE` line: operation number, last LSN, outcome hash, checkpoints, retired segments.
type Done = (usize, u64, u64, u64, u64);

/// The kill loop's stores: one tempdir per distinct base directory (`NEROFS_VFS_KILL_JOURNAL_DIR`,
/// `NEROFS_VFS_KILL_META_DIR`, `NEROFS_VFS_KILL_DATA_DIR`, each falling back to
/// `NEROFS_VFS_KILL_DIR`, then to the system temporary directory), each store at
/// `<tempdir>/dataset/<store>`. With one base this is the single-disk layout of WP-1.5.
fn kill_layout() -> (Vec<tempfile::TempDir>, Layout) {
    let common = std::env::var_os("NEROFS_VFS_KILL_DIR");
    let mut tmps: BTreeMap<Option<OsString>, tempfile::TempDir> = BTreeMap::new();
    let mut place = |var: &str, store: &str| -> PathBuf {
        let base = std::env::var_os(var).or_else(|| common.clone());
        let tmp = tmps.entry(base.clone()).or_insert_with(|| match base {
            Some(b) => tempfile::tempdir_in(b).unwrap(),
            None => tempfile::tempdir().unwrap(),
        });
        tmp.path().join("dataset").join(store)
    };
    let layout = Layout {
        journal: place(JOURNAL_DIR_ENV, "journal"),
        meta: place(META_DIR_ENV, "meta"),
        data: place(DATA_DIR_ENV, "data"),
    };
    (tmps.into_values().collect(), layout)
}

/// The power-cut mode's two commands (`NEROFS_VFS_CUT_CMD`, `NEROFS_VFS_RESTORE_CMD`).
struct PowerCut {
    cut: String,
    restore: String,
}

fn power_cut() -> Option<PowerCut> {
    match (std::env::var(CUT_ENV).ok(), std::env::var(RESTORE_ENV).ok()) {
        (Some(cut), Some(restore)) => Some(PowerCut { cut, restore }),
        (None, None) => None,
        _ => panic!("{CUT_ENV} and {RESTORE_ENV} must be set together"),
    }
}

/// Runs a power-cut command with `sh -c` (with the cut number in `NEROFS_VFS_CUT_INDEX`) and
/// returns how long it took. A failure prints the command's output first (so it is visible even
/// if the child cannot be reaped), then kills the child and fails the test.
fn run_hook(what: &str, cmd: &str, index: u64, child: &mut Child, ctx: &str) -> Duration {
    let start = Instant::now();
    let out = Command::new("sh")
        .arg("-c")
        .arg(cmd)
        .env(CUT_INDEX_ENV, index.to_string())
        .stdin(Stdio::null())
        .output();
    let elapsed = start.elapsed();
    if matches!(&out, Ok(o) if o.status.success()) {
        return elapsed;
    }
    let msg = match out {
        Ok(o) => format!(
            "{ctx}: {what} command `{cmd}` failed ({}):\nstdout:\n{}\nstderr:\n{}",
            o.status,
            String::from_utf8_lossy(&o.stdout),
            String::from_utf8_lossy(&o.stderr)
        ),
        Err(e) => format!("{ctx}: {what} command `{cmd}` did not start: {e}"),
    };
    eprintln!("{msg}");
    let _ = child.kill();
    let _ = child.wait();
    panic!("{msg}");
}

/// The run state (third field of `/proc/<pid>/task/<tid>/stat`) of every thread of `pid`.
fn thread_states(pid: u32) -> Vec<char> {
    let Ok(tasks) = std::fs::read_dir(format!("/proc/{pid}/task")) else {
        return Vec::new();
    };
    tasks
        .filter_map(Result::ok)
        // A thread that exited between the listing and the read is gone; skip it.
        .filter_map(|t| std::fs::read_to_string(t.path().join("stat")).ok())
        .filter_map(|s| {
            s.rsplit_once(')')
                .and_then(|(_, rest)| rest.trim_start().chars().next())
        })
        .collect()
}

/// Kills and reaps the child, then fails the test (the child must not stay stopped).
fn fail_with_child(child: &mut Child, msg: &str) -> ! {
    eprintln!("{msg}");
    let _ = child.kill();
    let _ = child.wait();
    panic!("{msg}");
}

/// Stops the child with `SIGSTOP` and returns once the group stop is under way: at least one
/// thread is stopped and every other one is stopped or in uninterruptible sleep (inside a system
/// call, for example an `fdatasync`). From here on no thread runs user code, so the child
/// reports nothing more: a thread inside a call stops when the call returns, before it can
/// report. A sync still in flight is left running, so the cut can land in the middle of it (torn
/// journal tails, half-done checkpoints and retirements stay reachable crash states).
fn stop_child(child: &mut Child, ctx: &str) {
    let pid = child.id();
    match Command::new("kill")
        .args(["-STOP", &pid.to_string()])
        .status()
    {
        Ok(s) if s.success() => {}
        other => fail_with_child(child, &format!("{ctx}: kill -STOP {pid} failed: {other:?}")),
    }
    let deadline = Instant::now() + Duration::from_secs(10);
    loop {
        let states = thread_states(pid);
        if states.iter().any(|s| matches!(s, 'T' | 't'))
            && states.iter().all(|s| matches!(s, 'T' | 't' | 'D'))
        {
            return;
        }
        if Instant::now() >= deadline {
            fail_with_child(
                child,
                &format!("{ctx}: the child did not stop within 10 s (thread states {states:?})"),
            );
        }
        std::thread::sleep(Duration::from_millis(1));
    }
}

/// The device id of the file system holding `p`.
fn dev_of(p: &Path) -> u64 {
    use std::os::unix::fs::MetadataExt as _;
    std::fs::metadata(p).unwrap().dev()
}

/// Minimum, mean and maximum of a series of durations.
#[derive(Default)]
struct Timing {
    count: u32,
    total: Duration,
    min: Duration,
    max: Duration,
    last: Duration,
}

impl Timing {
    fn add(&mut self, d: Duration) {
        self.min = if self.count == 0 { d } else { self.min.min(d) };
        self.max = self.max.max(d);
        self.last = d;
        self.total += d;
        self.count += 1;
    }
}

impl std::fmt::Display for Timing {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let mean = self.total.checked_div(self.count).unwrap_or_default();
        write!(
            f,
            "min {} ms, mean {} ms, max {} ms",
            self.min.as_millis(),
            mean.as_millis(),
            self.max.as_millis()
        )
    }
}

/// OQ-5 on a real, small file system that holds journal, metadata and data: it fills up with
/// `NoSpace`, never with a failed dataset, and removing files gives room for more, also after a
/// reopen. Needs a file system of its own, for example a 24 MiB tmpfs or loop-mounted ext4, given in
/// `NEROFS_VFS_SMALL_FS_DIR`; without it the test does nothing.
#[test]
fn a_full_file_system_never_fails_the_dataset() {
    let Some(base) = std::env::var_os("NEROFS_VFS_SMALL_FS_DIR") else {
        return;
    };
    for size in [700usize, 4 << 10, 64 << 10, 1 << 20] {
        let tmp = tempfile::tempdir_in(&base).unwrap();
        let at = |name: &str| tmp.path().join(name);
        let layout = Layout {
            journal: at("journal"),
            meta: at("meta"),
            data: at("data"),
        };
        prepare(&layout);
        let su = Principal::root();
        for round in 0..3 {
            let clock = Arc::new(SystemClock::new());
            let v = open_real(&layout, clock, ApplierMode::Thread);
            v.set_quota_accounting(round > 0).unwrap();
            let bytes = vec![round as u8 + 1; size];
            let mut files = 0usize;
            let err = loop {
                let name = format!("f{files}").into_bytes();
                let done = v
                    .create(&su, InodeId::ROOT, &name, 0o600)
                    .and_then(|f| v.write(&su, f.ino, 0, &bytes, Durability::LocalDurable));
                match done {
                    Ok(_) => files += 1,
                    Err(e) => break e,
                }
            };
            let ctx = format!("{size} bytes, round {round}, {files} files");
            println!("small file system: {ctx}");
            assert_eq!(err.kind(), nerofs_core::ErrorKind::NoSpace, "{ctx}: {err}");
            assert!(v.failures().is_empty(), "{ctx}: {:?}", v.failures());
            assert!(files > 1, "{ctx}");
            v.close().unwrap();
            let v = open_real(&layout, Arc::new(SystemClock::new()), ApplierMode::Thread);
            for n in 0..=files {
                let name = format!("f{n}").into_bytes();
                match v.lookup(&su, InodeId::ROOT, &name) {
                    Ok(a) if n < files => {
                        assert_eq!(v.read(&su, a.ino, 0, 2 << 20).unwrap(), bytes, "{ctx}");
                    }
                    Ok(_) => {}
                    Err(e) => assert!(n == files, "{ctx}: file {n}: {e}"),
                }
                let _ = v.unlink(&su, InodeId::ROOT, &name);
            }
            v.close().unwrap();
        }
    }
}

/// What `each_store_may_be_the_full_one` fills a store with.
#[derive(Debug, Clone, Copy)]
enum Filler {
    Files(usize),
    /// One byte in every block of one file.
    Sparse,
    /// Empty files with a large extended attribute.
    Xattrs,
}

/// OQ-5 with default options, whichever of the stores is on the small file system (the others are
/// in the system's temporary directory): it fills up with `NoSpace`; attribute changes, which are
/// never refused, do not wear the reserve down; removing files gives the room back; and the dataset
/// opens again with everything it had. `NEROFS_VFS_SMALL_FS_DIR` as above; a file system with
/// few inodes, for example `mount -t tmpfs -o size=1g,nr_inodes=2000`, may be given in
/// `NEROFS_VFS_FEW_FILES_DIR`.
#[test]
fn each_store_may_be_the_full_one() {
    let small = std::env::var_os("NEROFS_VFS_SMALL_FS_DIR").map(PathBuf::from);
    let few = std::env::var_os("NEROFS_VFS_FEW_FILES_DIR").map(PathBuf::from);
    let fillers = [
        Filler::Files(0),
        Filler::Files(1),
        Filler::Files(700),
        Filler::Files(5_000),
        Filler::Files(1 << 20),
        Filler::Sparse,
        Filler::Xattrs,
    ];
    for filler in fillers {
        for stores in ["all", "journal", "meta", "data"] {
            if let Some(dir) = &small {
                fill_and_recover(dir, stores, filler, 2);
            }
        }
        if let (Some(dir), Filler::Files(_)) = (&few, filler) {
            // The data plane keeps the directories it made (at most 65 792), so each round finds
            // fewer free inodes on so small a file system.
            fill_and_recover(dir, "all", filler, 8);
            fill_and_recover(dir, "data", filler, 8);
        }
    }
}

/// The metadata alone on the small file system of `NEROFS_VFS_SMALL_FS_DIR`, the other stores
/// elsewhere.
fn small_metadata() -> Option<(Layout, [tempfile::TempDir; 2])> {
    let small = std::env::var_os("NEROFS_VFS_SMALL_FS_DIR")?;
    let dirs = [
        tempfile::tempdir_in(small).unwrap(),
        tempfile::tempdir().unwrap(),
    ];
    let layout = Layout {
        journal: dirs[1].path().join("journal"),
        meta: dirs[0].path().join("meta"),
        data: dirs[1].path().join("data"),
    };
    prepare(&layout);
    Some((layout, dirs))
}

fn open_default(layout: &Layout) -> RealVfs {
    open_with(layout, Arc::new(SystemClock::new()), VfsOptions::default()).0
}

/// Creates files `<prefix>0`, `<prefix>1`, … with an extended attribute of `size(n)` bytes until
/// one is refused, and returns how many there are.
fn fill_with_xattrs(v: &RealVfs, prefix: &str, size: impl Fn(usize) -> usize) -> usize {
    let su = Principal::root();
    for n in 0.. {
        let done = v
            .create(&su, InodeId::ROOT, format!("{prefix}{n}").as_bytes(), 0o600)
            .and_then(|f| {
                let flags = crate::vfs::SetXattrFlags::Default;
                let ns = nerofs_metadata::schema::XattrNamespace::User;
                v.setxattr(&su, f.ino, ns, b"x", &vec![7; size(n)], flags)
            });
        if let Err(e) = done {
            assert_eq!(
                e.kind(),
                nerofs_core::ErrorKind::NoSpace,
                "{prefix}{n}: {e}"
            );
            assert!(v.failures().is_empty(), "{prefix}{n}: {:?}", v.failures());
            return n;
        }
    }
    unreachable!()
}

fn remove_if_there(v: &RealVfs, name: &str) {
    match v.unlink(&Principal::root(), InodeId::ROOT, name.as_bytes()) {
        Ok(_) => {}
        Err(e) => assert_eq!(e.kind(), nerofs_core::ErrorKind::NotFound, "{name}: {e}"),
    }
}

/// The file of the metadata engine need not shrink when rows are removed, but the next open gives the
/// room back, for rows of every size.
#[test]
fn removed_metadata_makes_room_again() {
    let Some((layout, _dirs)) = small_metadata() else {
        return;
    };
    let mixed =
        |round: usize| move |n: usize| [100, 900, 5_000, 20_000, 60_000][(n * 7 + round) % 5];
    let mut first = [0; 2];
    for round in 0..16 {
        let v = open_default(&layout);
        let files = if round % 2 == 0 {
            fill_with_xattrs(&v, "f", mixed(round / 2))
        } else {
            fill_with_xattrs(&v, "f", |_| 900)
        };
        for n in 0..=files {
            remove_if_there(&v, &format!("f{n}"));
        }
        // Without a reopen there may be room or not; it must not fail.
        let more = fill_with_xattrs(&v, "g", mixed(round));
        println!("metadata alone, round {round}: {files} files, {more} without a reopen");
        for n in 0..=more {
            remove_if_there(&v, &format!("g{n}"));
        }
        if round < 2 {
            first[round] = files;
        }
        assert!(
            files >= first[round % 2] / 2,
            "{files} files, first {first:?}"
        );
        v.close().unwrap();
    }
    open_default(&layout).close().unwrap();
}

/// What is free inside the metadata engine is in pieces: large rows that do not fit in them must not
/// take the last space of the file system.
#[test]
fn large_rows_in_a_fragmented_engine_leave_room_to_reopen() {
    for small in [1_200usize, 3_000, 7_000] {
        for keep in [2usize, 3, 8] {
            let Some((layout, _dirs)) = small_metadata() else {
                return;
            };
            let v = open_default(&layout);
            let files = fill_with_xattrs(&v, "s", |_| small);
            for n in (0..=files).filter(|n| n % keep != 0) {
                remove_if_there(&v, &format!("s{n}"));
            }
            v.checkpoint().unwrap();
            let large = fill_with_xattrs(&v, "l", |_| 60_000);
            // Small rows may go on in what the large ones cannot use.
            let more = fill_with_xattrs(&v, "t", |n| [100, 2_000][n % 2]);
            v.checkpoint().unwrap();
            let left = nerofs_metadata::engine::MetadataEngine::host_room(&*v.inner.engine)
                .unwrap()
                .unwrap()
                .avail_bytes;
            println!(
                "rows of {small}, one in {keep} of {files} kept: {large} large, {more} small, {left} bytes left"
            );
            assert!(left >= 256 << 10, "{left} bytes left");
            assert!(v.failures().is_empty(), "{:?}", v.failures());
            drop(v);
            let v = open_default(&layout);
            let su = Principal::root();
            assert!(v.lookup(&su, InodeId::ROOT, b"s0").is_ok());
            remove_if_there(&v, "s0");
            v.close().unwrap();
        }
    }
}

/// Every round takes at least one part in `part` of the first one.
fn fill_and_recover(small: &Path, stores: &str, filler: Filler, part: usize) {
    /// A store that is not limited never fills; enough to fill the small one several times.
    const MOST: usize = 12_000;
    let on_small = tempfile::tempdir_in(small).unwrap();
    let elsewhere = tempfile::tempdir().unwrap();
    let at = |name: &str| {
        let small = stores == "all" || stores == name;
        let root = if small { &on_small } else { &elsewhere };
        root.path().join(name)
    };
    let layout = Layout {
        journal: at("journal"),
        meta: at("meta"),
        data: at("data"),
    };
    prepare(&layout);
    let open = || open_with(&layout, Arc::new(SystemClock::new()), VfsOptions::default()).0;
    let su = Principal::root();
    let name = |n: usize| format!("f{n}").into_bytes();
    let mut first = 0;
    for round in 0..3 {
        let v = open();
        let keep = v.create(&su, InodeId::ROOT, b"keep", 0o600);
        let keep = keep.or_else(|_| v.lookup(&su, InodeId::ROOT, b"keep"));
        let keep = keep.unwrap().ino;
        let step = |n: usize| -> nerofs_core::Result<()> {
            match filler {
                Filler::Files(size) => {
                    let f = v.create(&su, InodeId::ROOT, &name(n), 0o600)?;
                    if size > 0 {
                        v.write(&su, f.ino, 0, &vec![7; size], Durability::Volatile)?;
                    }
                }
                Filler::Sparse => {
                    v.write(&su, keep, n as u64 * 4096, b"x", Durability::Volatile)?;
                }
                Filler::Xattrs => {
                    let f = v.create(&su, InodeId::ROOT, &name(n), 0o600)?;
                    let flags = crate::vfs::SetXattrFlags::Default;
                    v.setxattr(
                        &su,
                        f.ino,
                        nerofs_metadata::schema::XattrNamespace::User,
                        b"x",
                        &[7; 60_000],
                        flags,
                    )?;
                }
            }
            Ok(())
        };
        let most = if matches!(filler, Filler::Files(s) if s > 5_000) {
            200
        } else {
            MOST
        };
        let (mut done, mut refused) = (0, None);
        while done < most && refused.is_none() {
            match step(done) {
                Ok(()) => done += 1,
                Err(e) => refused = Some(e),
            }
        }
        let ctx = format!(
            "{stores} on {}, {filler:?}, round {round}: {done}",
            small.display()
        );
        println!(
            "{ctx}, then {:?}",
            refused.as_ref().map(nerofs_core::Error::kind)
        );
        if let Some(e) = &refused {
            assert_eq!(e.kind(), nerofs_core::ErrorKind::NoSpace, "{ctx}: {e}");
        }
        assert!(v.failures().is_empty(), "{ctx}: {:?}", v.failures());
        if round == 0 {
            first = done;
        }
        assert!(
            done > 0 && done >= first / part,
            "{ctx}: {first} in the first round"
        );
        for n in 0..10_000 {
            let set = crate::vfs::SetAttr {
                mode: Some(0o600 | (n & 7)),
                ..crate::vfs::SetAttr::default()
            };
            v.setattr(&su, keep, set)
                .unwrap_or_else(|e| panic!("{ctx}: chmod {n}: {e}"));
        }
        v.sync().unwrap();
        assert!(v.failures().is_empty(), "{ctx}: {:?}", v.failures());
        drop(v);
        let v = open();
        for n in 0..=done {
            match (filler, v.lookup(&su, InodeId::ROOT, &name(n))) {
                (Filler::Files(size), Ok(f)) if n < done => {
                    let bytes = v.read(&su, f.ino, 0, 2 << 20).unwrap();
                    assert!(bytes == vec![7; size], "{ctx}: file {n}");
                }
                (Filler::Sparse, _) if n < done => {
                    assert_eq!(
                        v.read(&su, keep, n as u64 * 4096, 1).unwrap(),
                        b"x",
                        "{ctx}"
                    );
                }
                (Filler::Files(_) | Filler::Xattrs, Err(e)) if n < done => {
                    panic!("{ctx}: file {n}: {e}")
                }
                _ => {}
            }
        }
        for n in 0..=done {
            match v.unlink(&su, InodeId::ROOT, &name(n)) {
                Ok(_) => {}
                Err(e) => assert_eq!(e.kind(), nerofs_core::ErrorKind::NotFound, "{ctx}: {e}"),
            }
        }
        let empty = crate::vfs::SetAttr {
            size: Some(0),
            ..crate::vfs::SetAttr::default()
        };
        v.setattr(&su, keep, empty).unwrap();
        v.close().unwrap();
    }
}

#[test]
fn sigkill_then_recover_keeps_every_acknowledged_operation() {
    in_own_process(
        "sigkill_then_recover_keeps_every_acknowledged_operation",
        || sigkill_loop(false),
    );
}

/// The same loop with quota accounting on (`WP-2.5a`, T-C2): after every kill the counters equal a
/// recount.
#[test]
fn quota_sigkill() {
    in_own_process("quota_sigkill", || sigkill_loop(true));
}

/// Runs `test`, the body of the test `name` of this file, in a process of its own: its bound on the
/// resident memory is to find a leak there, and the other tests of this binary run beside it.
fn in_own_process(name: &str, test: impl FnOnce()) {
    if std::env::var_os(ALONE_ENV).is_some() {
        return test();
    }
    let mut child = Command::new(std::env::current_exe().unwrap())
        .arg(format!("vfs::tests::real::{name}"))
        .args(["--exact", "--nocapture", "--test-threads=1"])
        .env(ALONE_ENV, "1")
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .spawn()
        .unwrap();
    let mut passed = false;
    for line in BufReader::new(child.stdout.take().unwrap()).lines() {
        let line = line.unwrap();
        passed |= line.starts_with("test result: ok. 1 passed;");
        // Not the harness's own lines: whoever counts tests would count this one twice.
        let ours = ["vfs sigkill", "vfs power cut"];
        if let Some(at) = ours.iter().find_map(|start| line.find(start)) {
            println!("{}", &line[at..]);
        }
    }
    let status = child.wait().unwrap();
    assert!(
        status.success() && passed,
        "{name} failed in its own process ({status}), see the messages above"
    );
}

fn sigkill_loop(quotas: bool) {
    let iterations = env_count("NEROFS_VFS_KILL_ITERS", 3);
    let mut seed = env_count("NEROFS_VFS_KILL_SEED", 0x1234_5678);
    let cut = power_cut();
    println!("vfs sigkill: seed {seed:#x}, {iterations} kills");
    let (mut tmps, layout) = kill_layout();
    if cut.is_some() {
        println!(
            "vfs sigkill: power-cut mode; journal {}, metadata {}, data {}",
            layout.journal.display(),
            layout.meta.display(),
            layout.data.display()
        );
        // A failed cut is not reproducible from the seed (writeback timing varies): keep the
        // recovered dataset for inspection; a passing run removes it at the end.
        for t in &mut tmps {
            t.disable_cleanup(true);
        }
    }
    prepare(&layout);
    if quotas {
        count_quotas(&layout, &clock_at(START_NANOS));
    }
    if cut.is_some() {
        let devs = layout.dirs().map(dev_of);
        let tmp_dev = dev_of(&std::env::temp_dir());
        assert!(
            devs[0] != devs[1] && devs[1] != devs[2] && devs[0] != devs[2],
            "power-cut mode needs the three stores on three file systems (devices {devs:?})"
        );
        assert!(
            !devs.contains(&tmp_dev),
            "power-cut mode: a store is on the system temporary directory's file system"
        );
    }
    let (mut cut_time, mut restore_time, mut cycle_time) =
        (Timing::default(), Timing::default(), Timing::default());
    // Power-cut mode: reported operations the cut lost, cuts that lost any, and canary files
    // (one per store file system and cut) that survived a cut.
    let (mut lost_ops, mut lossy_cuts, mut canaries_kept) = (0usize, 0u64, 0u64);
    let canaries: Vec<PathBuf> = tmps.iter().map(|t| t.path().join(CANARY)).collect();
    let exe = std::env::current_exe().unwrap();
    let clock = Arc::new(ManualClock::new(START_NANOS));
    let mut model = Model::new(&*clock);
    let mut wall = START_NANOS;
    let mut fresh = 0u64;
    let mut total_done = 0usize;
    let (mut checkpoints, mut retired) = (0u64, 0u64);
    let mut last_acked = Lsn::ZERO;
    let epoch = env_count("NEROFS_VFS_KILL_EPOCH", DEFAULT_EPOCH).max(1);
    // Memory notes. The nightly run of 2026-12-03 failed this bound at iteration 3 (1051 MiB for
    // 67 MB of live data). The parent used to hold every planned write's bytes until the
    // iteration was verified (up to 340 MiB, see `StoredOp`), and the model, its clone, the
    // state read back, the model's state and the host files as separate copies; the allocator
    // kept what was freed (thread arenas, fragmentation). Now it holds the previous model, then
    // the candidate model and the state read back, and the planner's clone while a child runs:
    // never more than two copies of the file bytes at once. The final line of a run prints the
    // true peak (`VmHWM`, which includes the moments two copies are alive); the lab figures are
    // in the commit history. Most of the resident size is freed memory the allocator keeps.
    let max_rss = env_count("NEROFS_VFS_KILL_MAX_RSS_MIB", DEFAULT_MAX_RSS_MIB);
    let (mut peak_rss, mut epochs, mut live) = (0u64, 1u64, 0u64);
    for iter in 0..iterations {
        if iter > 0 && iter % epoch == 0 {
            // A fresh dataset: the old one, its model and its checkpoints are dropped. The
            // sequence stays deterministic (the seed, the wall clock and the generator carry on).
            for dir in layout.dirs() {
                std::fs::remove_dir_all(dir).unwrap();
            }
            prepare(&layout);
            // The new root is stamped with the wall time at which the next child starts.
            clock.set_wall(wall);
            model = Model::new(&*clock);
            if quotas {
                count_quotas(&layout, &clock);
            }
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
            .env(CHILD_JOURNAL_ENV, &layout.journal)
            .env(CHILD_META_ENV, &layout.meta)
            .env(CHILD_DATA_ENV, &layout.data)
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
                        op: StoredOp::new(op),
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
        if let Some(pc) = &cut {
            // Stopped first: every report the child wrote followed a sync that completed
            // before the cut, so every report is an acknowledgement, as with a kill.
            let cycle = Instant::now();
            stop_child(&mut child, &ctx);
            for c in &canaries {
                if let Err(e) = std::fs::write(c, b"dropped by the cut") {
                    let msg = format!("{ctx}: canary {} not written: {e}", c.display());
                    fail_with_child(&mut child, &msg);
                }
            }
            cut_time.add(run_hook("cut", &pc.cut, iter, &mut child, &ctx));
            child.kill().unwrap();
            child.wait().unwrap();
            restore_time.add(run_hook("restore", &pc.restore, iter, &mut child, &ctx));
            cycle_time.add(cycle.elapsed());
            for c in &canaries {
                if c.exists() {
                    // Rare (a file-system commit between the write and the cut); removed
                    // durably so it cannot count again.
                    canaries_kept += 1;
                    std::fs::remove_file(c).unwrap();
                    sync_dir(c.parent().unwrap());
                }
            }
        } else {
            child.kill().unwrap();
            child.wait().unwrap();
        }
        reader.join().unwrap();
        (wall, fresh) = writer.join().unwrap();
        let plan = std::mem::take(&mut *plan.lock().unwrap());
        let done = std::mem::take(&mut *done.lock().unwrap());
        let mut acked = last_acked;
        for (i, &(n, lsn, hash, _, _)) in done.iter().enumerate() {
            assert_eq!(n, i, "{ctx}: operations reported out of order");
            assert_eq!(
                hash,
                plan[n].hash,
                "{ctx}: outcome of {:?} differs from the model",
                plan[n].op.op()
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
            &layout,
            Arc::clone(&clock) as Arc<dyn Clock>,
            ApplierMode::Manual,
        );
        let end = v.last_lsn();
        assert!(
            end >= acked,
            "{ctx}: acknowledged {acked}, journal ends at {end}"
        );
        let covered = done.iter().take_while(|d| Lsn::new(d.1) <= end).count();
        // The candidate is a clone of the previous model (a clone holds each file in a buffer of
        // exactly its length; a model that lived on would keep the capacity of every file's
        // largest size, as `Vec` never gives capacity back). The previous model is dropped at
        // once, so the clone and the state read back below are the only two copies alive.
        let previous = std::mem::replace(&mut model, Model::new(&*clock));
        let mut candidate = model_after(&previous, &plan, covered, &clock);
        drop(previous);
        let state = vfs_state(&v).unwrap();
        let mut matched = covered;
        let mut ok = state_matches(&state, &candidate);
        if !ok && covered == done.len() && covered < plan.len() {
            // The operation that was running when the kill came may be in the journal.
            clock.set_wall(plan[covered].wall);
            model::apply(&mut candidate, &plan[covered].op.op(), &*clock);
            matched = covered + 1;
            ok = state_matches(&state, &candidate);
        }
        // The same equality as before, on the whole state; on a failure the model's state is
        // built (a copy) only to show the difference.
        if !ok {
            assert_eq!(
                model_state(&candidate),
                state,
                "{ctx}: recovered state (journal end {end}) is not the model after {matched} of {} reported operations",
                done.len()
            );
            panic!(
                "{ctx}: harness bug: `state_matches` says the recovered state differs from the model, but the full comparison (`model_state` against `vfs_state`) finds them equal"
            );
        }
        let (state_inodes, state_entries) = (
            state.attrs.len(),
            state.dirs.values().map(Vec::len).sum::<usize>(),
        );
        drop(state);
        if cut.is_some() {
            let lost = done.len().saturating_sub(matched);
            lost_ops += lost;
            lossy_cuts += u64::from(lost > 0);
            eprintln!(
                "vfs power cut {iter}: cut {} ms, restore {} ms, {} reported, recovered {matched}, lost {lost}, journal end {end}",
                cut_time.last.as_millis(),
                restore_time.last.as_millis(),
                done.len()
            );
        }
        candidate.check_invariants().unwrap();
        assert_eq!(v.quota_accounting(), quotas, "{ctx}");
        if quotas {
            assert_eq!(v.verify_quotas().unwrap(), [], "{ctx}");
        }
        // I-2: no id the model handed out (a reader may have seen it) is reissued.
        let next = v.next_inode_id().unwrap();
        assert!(
            next >= model_next(&candidate),
            "{ctx}: next id {next} is below the model's {}",
            model_next(&candidate)
        );
        // M-5: no orphan keys in the engine, and the host files are exactly the live files.
        let (inodes, dirents, cookies) = engine_counts(&*engine);
        assert_eq!(inodes, state_inodes, "{ctx}: orphan or missing inode keys");
        assert_eq!(
            dirents, state_entries,
            "{ctx}: orphan or missing dirent keys"
        );
        assert_eq!(
            cookies, state_entries,
            "{ctx}: cookie index differs from the dirents"
        );
        assert!(
            host_files_match(&layout.data, &candidate),
            "{ctx}: host data files differ from the model"
        );
        assert!(candidate.set_next_inode(InodeId::new(next).unwrap()));
        v.close().unwrap();
        // The bound is checked on the current resident size, as before, here with the candidate
        // model alive and the state read back gone; the allocator keeps freed memory. The true peak
        // (`VmHWM`, which includes the moments with two copies alive) is printed with it.
        let rss = rss_mib();
        peak_rss = peak_rss.max(rss);
        assert!(
            rss <= max_rss,
            "{ctx}: the parent holds {rss} MiB, above the {max_rss} MiB bound"
        );
        // History older than this verified point is not needed any more.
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
                "vfs sigkill: {kills} kills, {total_done} operations checked, {checkpoints} checkpoints, {retired} retirements, {live} live bytes, {} MiB resident (peak sample {peak_rss}, VmHWM {}), dataset {epochs}",
                rss_mib(),
                hwm_mib()
            );
        }
    }
    let dir_entries = model.dir_entries(InodeId::ROOT).map_or(0, |e| e.len());
    println!(
        "vfs sigkill: {iterations} kills, {total_done} operations reported, last journal end {last_acked}, {checkpoints} checkpoints and {retired} segment retirements in the children, {dir_entries} root entries, {live} live bytes, {epochs} datasets, peak sample {peak_rss} MiB resident, VmHWM {} MiB",
        hwm_mib()
    );
    if cut.is_some() {
        println!(
            "vfs power cut: {iterations} cuts, {lossy_cuts} cuts lost reported operations ({lost_ops} in all), {canaries_kept} of {} unsynced canary files survived; cut command {cut_time}; restore command {restore_time}; stop to restored {cycle_time}",
            iterations * canaries.len() as u64
        );
        // A cut that reaches the page cache drops nearly every canary; one that does not keeps
        // them all. At most a tenth may survive (at least one, for very short runs).
        let canaries_written = iterations * canaries.len() as u64;
        assert!(
            canaries_kept <= (canaries_written / 10).max(1),
            "{canaries_kept} of {} unsynced canary files survived the cuts: the cut does not drop the page cache",
            iterations * canaries.len() as u64
        );
    }
    if iterations > 0 {
        assert!(checkpoints > 0, "no checkpoint ran in any child");
        assert!(retired > 0, "no segment was retired in any child");
    }
    if cut.is_some() {
        // Passed: the kept datasets are not needed.
        for t in &tmps {
            std::fs::remove_dir_all(t.path()).unwrap();
        }
    }
}

/// Exit status of the `T-K3` check command when the kernel log shows no injected error.
const NOT_INJECTED: i32 = 3;
/// How long a run waits for the injected error to reach the stack. A checkpoint is due every
/// 100 ms, so all three stores are synced many times over.
const LATCH_TIMEOUT: Duration = Duration::from_secs(60);

/// Runs one `T-K3` command with the number of the run; returns its exit status.
fn error_writes_hook(var: &str, run: u64) -> i32 {
    let cmd = std::env::var(var).unwrap_or_else(|e| panic!("{var}: {e}"));
    let out = Command::new("sh")
        .arg("-c")
        .arg(&cmd)
        .env("NEROFS_TK3_RUN", run.to_string())
        .stdin(Stdio::null())
        .output()
        .unwrap();
    let code = out.status.code().unwrap_or(-1);
    assert!(
        code == 0 || (code == NOT_INJECTED && var == "NEROFS_TK3_CHECK_CMD"),
        "{var} failed in run {run} with {code}: {}{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    code
}

/// Nothing that changes the dataset succeeds any more, and nothing more is logged.
fn assert_latched(v: &RealVfs, ctx: &str) {
    let causes = v.failures();
    assert!(!causes.is_empty(), "{ctx}: the failure is gone");
    let last = v.last_lsn();
    let root = Principal::root();
    let read_only = nerofs_core::ErrorKind::ReadOnly;
    for class in [Durability::Volatile, Durability::LocalDurable] {
        let e = v
            .write(&root, InodeId::ROOT, 0, b"late", class)
            .unwrap_err();
        assert_eq!(e.kind(), read_only, "{ctx}: write {class}: {e}");
    }
    let e = v.create(&root, InodeId::ROOT, b"late", 0o644).unwrap_err();
    assert_eq!(e.kind(), read_only, "{ctx}: create: {e}");
    let e = v.sync().unwrap_err();
    assert_eq!(e.kind(), read_only, "{ctx}: sync: {e}");
    assert_eq!(v.last_lsn(), last, "{ctx}: something was logged");
    assert!(
        causes.iter().all(|c| v.failures().contains(c)),
        "{ctx}: a cause is gone"
    );
}

/// `T-K3`: one device fails every write. The first failure latches the dataset, also after the
/// device works again; after a remount every acknowledged operation is present. A run in which the
/// kernel reported no injected error does not count and is repeated.
#[test]
fn error_writes_latch_then_recover_keeps_every_acknowledged_operation() {
    if std::env::var_os("NEROFS_TK3_INJECT_CMD").is_none() {
        return;
    }
    let runs = env_count("NEROFS_TK3_RUNS", 100);
    let seed = env_count("NEROFS_TK3_SEED", 1);
    let device = std::env::var("NEROFS_TK3_DEVICE").unwrap();
    let cause = match device.as_str() {
        "journal" => FailureCause::Journal,
        "meta" => FailureCause::Engine,
        "data" => FailureCause::DataPlane,
        other => panic!("NEROFS_TK3_DEVICE is {other}"),
    };
    let (mut tmps, layout) = kill_layout();
    // Kept for inspection when the test fails.
    for t in &mut tmps {
        t.disable_cleanup(true);
    }
    prepare(&layout);
    let devs = layout.dirs().map(dev_of);
    assert!(
        devs[0] != devs[1] && devs[1] != devs[2] && devs[0] != devs[2],
        "the three stores must be on three file systems (devices {devs:?})"
    );
    println!("vfs T-K3 {device}: seed {seed}, {runs} runs, stores {layout:?}");

    let mut rng = SeededRng::new(seed);
    let model_clock = ManualClock::new(START_NANOS);
    let vfs_clock = Arc::new(OpClock {
        wall: AtomicI64::new(START_NANOS),
        sys: SystemClock::new(),
    });
    let open = |mode| open_parts(&layout, Arc::clone(&vfs_clock) as Arc<dyn Clock>, mode);
    let mut model = Model::new(&model_clock);
    let (mut wall, mut fresh) = (START_NANOS, 0u64);
    let mut last_acked = Lsn::ZERO;
    let (mut counted, mut attempts, mut operations, mut lost) = (0u64, 0u64, 0usize, 0usize);
    while counted < runs {
        attempts += 1;
        assert!(
            attempts <= runs * 2 + 10,
            "only {counted} of {attempts} runs saw an injected error"
        );
        let ctx = format!("seed {seed} device {device} run {attempts}");
        let (v, engine) = open(ApplierMode::Thread);
        let mut ahead = model.clone();
        let mut plan = Vec::<Planned>::new();
        // The journal end after each operation that ended as the model says.
        let mut done = Vec::<Lsn>::new();
        let mut acked = last_acked;
        // One operation; false once the dataset has failed.
        let mut step = |acked: &mut Lsn, injected: bool| -> bool {
            wall += WALL_STEP;
            model_clock.set_wall(wall);
            vfs_clock.wall.store(wall, Ordering::SeqCst);
            let call = plan_op(&mut rng, &ahead, &mut fresh);
            let want = model::apply(&mut ahead, &call, &model_clock);
            assert_ne!(want, Outcome::ModelLimit);
            let before = v.last_lsn();
            let got = run_vfs(&v, &call);
            let end = v.last_lsn();
            let acks = acks_durably(&call, &want);
            let ok = got == want;
            // Only redb answers `ReadOnly` before the dataset has failed: once a write of its file has
            // failed, a read that needs the file is refused, while the commit that met the error may
            // not have returned to the applier yet.
            let refused = match got {
                Outcome::Err(nerofs_core::ErrorKind::Io) => true,
                Outcome::Err(nerofs_core::ErrorKind::ReadOnly) => cause == FailureCause::Engine,
                _ => false,
            };
            if injected && refused && v.failures().is_empty() {
                // A file system that has given up its journal answers every call with an I/O error,
                // which can be a moment before the write or sync that made it do so returns to the
                // applier. An operation can meet that where it asks the host before it logs
                // anything: a read, the block of a write, the free space. The error is honest if
                // nothing was logged (a new block of inode ids shows nowhere), and the dataset must
                // fail right after it.
                let ids = matches!(
                    call.op,
                    Op::Create { .. }
                        | Op::CreateExcl { .. }
                        | Op::Mkdir { .. }
                        | Op::Symlink { .. }
                );
                assert!(
                    end.get() <= before.get() + u64::from(ids),
                    "{ctx}: {call:?} was refused, but the journal went from {before} to {end}"
                );
                let deadline = Instant::now() + LATCH_TIMEOUT;
                while v.failures().is_empty() && Instant::now() < deadline {
                    std::thread::sleep(Duration::from_millis(1));
                }
            }
            assert!(
                ok || (matches!(got, Outcome::Err(_)) && !v.failures().is_empty()),
                "{ctx}: {call:?} ended with {got:?}, the model says {want:?}, failures {:?}",
                v.failures()
            );
            plan.push(Planned {
                acks,
                hash: outcome_hash(&want),
                op: StoredOp::new(call),
                wall,
            });
            if ok {
                done.push(end);
                if acks {
                    *acked = end;
                }
            }
            ok && v.failures().is_empty()
        };

        // 1. Acknowledge some operations.
        let mut left = 1 + SeededRng::new(seed ^ attempts).next_u64().unwrap() % 200;
        while left > 0 || acked == last_acked {
            assert!(
                step(&mut acked, false),
                "{ctx}: failed before the injection"
            );
            left = left.saturating_sub(1);
        }
        // 2. Inject, and go on until the dataset fails.
        error_writes_hook("NEROFS_TK3_INJECT_CMD", attempts);
        let deadline = Instant::now() + LATCH_TIMEOUT;
        let mut latched = false;
        while !latched && Instant::now() < deadline {
            latched = !step(&mut acked, true);
        }
        // 3. Did the kernel report an error?
        let injected = error_writes_hook("NEROFS_TK3_CHECK_CMD", attempts) == 0;
        assert!(
            latched || !injected,
            "{ctx}: the device failed writes for {LATCH_TIMEOUT:?} and nobody noticed"
        );
        if latched {
            assert_latched(&v, &ctx);
            assert!(
                v.failures().contains(&cause),
                "{ctx}: failed with {:?}",
                v.failures()
            );
        }
        // 4. The device works again; the dataset stays failed.
        error_writes_hook("NEROFS_TK3_RECOVER_CMD", attempts);
        if latched {
            assert_latched(&v, &ctx);
        }
        drop(v);
        drop(engine);

        // 5. Remount, reopen, compare with the model.
        error_writes_hook("NEROFS_TK3_REMOUNT_CMD", attempts);
        let (v, engine) = open(ApplierMode::Manual);
        let end = v.last_lsn();
        assert!(
            end >= acked,
            "{ctx}: acknowledged {acked}, journal ends at {end}"
        );
        let covered = done.iter().take_while(|lsn| **lsn <= end).count();
        let mut candidate = model_after(&model, &plan, covered, &model_clock);
        let state = vfs_state(&v).unwrap();
        let mut matched = covered;
        if !state_matches(&state, &candidate) && covered == done.len() && covered < plan.len() {
            // The operation that failed may be in the journal.
            model_clock.set_wall(plan[covered].wall);
            model::apply(&mut candidate, &plan[covered].op.op(), &model_clock);
            matched = covered + 1;
        }
        assert!(
            state_matches(&state, &candidate),
            "{ctx}: recovered state (journal end {end}) is not the model after {matched} of {} operations",
            plan.len()
        );
        candidate.check_invariants().unwrap();
        let next = v.next_inode_id().unwrap();
        assert!(
            next >= model_next(&candidate),
            "{ctx}: next id {next} is below the model's {}",
            model_next(&candidate)
        );
        let entries = state.dirs.values().map(Vec::len).sum::<usize>();
        assert_eq!(
            engine_counts(&*engine),
            (state.attrs.len(), entries, entries),
            "{ctx}: orphan or missing keys"
        );
        assert!(
            host_files_match(&layout.data, &candidate),
            "{ctx}: host data files differ from the model"
        );
        assert!(candidate.set_next_inode(InodeId::new(next).unwrap()));
        v.close().unwrap();
        operations += done.len();
        lost += done.len().saturating_sub(matched);
        model = candidate;
        last_acked = end;
        counted += u64::from(injected);
    }
    println!(
        "vfs T-K3 {device}: {counted} runs counted of {attempts}, {operations} operations, {lost} \
         unacknowledged ones lost, last journal end {last_acked}"
    );
    for t in &tmps {
        std::fs::remove_dir_all(t.path()).unwrap();
    }
}

/// The model after the first `count` planned operations.
fn model_after(start: &Model, plan: &[Planned], count: usize, clock: &ManualClock) -> Model {
    let mut m = start.clone();
    for p in plan.iter().take(count) {
        clock.set_wall(p.wall);
        model::apply(&mut m, &p.op.op(), clock);
    }
    m
}

/// Whether `state` (read back through the VFS) equals the model's state: the same equality as
/// `model_state(m) == *state` (attributes, directory listings and file bytes), without building
/// a second copy of every file's bytes.
fn state_matches(state: &State, m: &Model) -> bool {
    let attrs = m.all_attrs();
    if attrs != state.attrs {
        return false;
    }
    let (mut files, mut dirs) = (0usize, 0usize);
    for a in &attrs {
        if let Some(b) = m.file_bytes(a.ino) {
            files += 1;
            if state.files.get(&a.ino).map(Vec::as_slice) != Some(b) {
                return false;
            }
        }
        if let Some(d) = m.dir_entries(a.ino) {
            dirs += 1;
            if state.dirs.get(&a.ino) != Some(&d) {
                return false;
            }
        }
    }
    files == state.files.len() && dirs == state.dirs.len()
}

/// Whether the host data files below `data` (`<lo>/<mid>/<16 hex digits of the id>`, M-5) are
/// exactly the model's regular files, with the model's bytes: the same equality as comparing a
/// map of every host file with `model_state(m).files`. One file is read at a time; the ids seen
/// are kept (8 bytes per file), so an id found twice, an id the model does not have, a wrong
/// byte and a model file missing on the host all fail.
fn host_files_match(data: &Path, m: &Model) -> bool {
    let mut seen = BTreeSet::new();
    for lo in std::fs::read_dir(data).unwrap() {
        for mid in std::fs::read_dir(lo.unwrap().path()).unwrap() {
            for file in std::fs::read_dir(mid.unwrap().path()).unwrap() {
                let file = file.unwrap();
                let name = file.file_name().into_string().unwrap();
                let id = InodeId::new(u64::from_str_radix(&name, 16).unwrap()).unwrap();
                if !seen.insert(id) {
                    return false;
                }
                if m.file_bytes(id) != Some(std::fs::read(file.path()).unwrap().as_slice()) {
                    return false;
                }
            }
        }
    }
    let files: BTreeSet<InodeId> = m
        .all_attrs()
        .iter()
        .filter(|a| m.file_bytes(a.ino).is_some())
        .map(|a| a.ino)
        .collect();
    seen == files
}

#[cfg(test)]
mod harness_tests {
    use super::*;

    /// A model with two regular files, `a` (id 2) and `b` (id 3).
    fn two_files() -> (Model, InodeId, InodeId) {
        let clock = ManualClock::new(START_NANOS);
        let mut m = Model::new(&clock);
        let mut make = |name: &[u8], bytes: &[u8]| {
            let Outcome::Attr(attr) = model::apply(
                &mut m,
                &Call {
                    who: nerofs_core::principal::Principal::root(),
                    op: Op::Create {
                        dir: InodeId::ROOT,
                        name: name.to_vec(),
                        mode: 0o644,
                    },
                },
                &clock,
            ) else {
                panic!("create failed");
            };
            let ino = attr.ino;
            model::apply(
                &mut m,
                &Call {
                    who: nerofs_core::principal::Principal::root(),
                    op: Op::Write {
                        ino,
                        offset: 0,
                        data: bytes.to_vec(),
                        class: Durability::Volatile,
                    },
                },
                &clock,
            );
            ino
        };
        let a = make(b"a", b"alpha");
        let b = make(b"b", b"bravo");
        (m, a, b)
    }

    fn put(data: &Path, shard: &str, id: InodeId, bytes: &[u8]) {
        let dir = data.join(shard).join("00");
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(dir.join(format!("{:016x}", id.get())), bytes).unwrap();
    }

    #[test]
    fn host_files_must_be_exactly_the_models_files() {
        let (m, a, b) = two_files();
        let tmp = tempfile::tempdir().unwrap();
        let d = tmp.path();
        std::fs::create_dir(d.join("keep")).unwrap();
        // Both files present, right bytes.
        put(d, "s1", a, b"alpha");
        put(d, "s1", b, b"bravo");
        assert!(host_files_match(d, &m));
        // A file the model has is missing.
        std::fs::remove_dir_all(d).unwrap();
        std::fs::create_dir(d).unwrap();
        put(d, "s1", a, b"alpha");
        assert!(!host_files_match(d, &m));
        // `a` twice (a stale copy in another shard, same bytes) and `b` missing: the count of
        // files equals the model's, the set does not.
        put(d, "s2", a, b"alpha");
        assert!(!host_files_match(d, &m));
        // A wrong byte.
        std::fs::remove_dir_all(d).unwrap();
        std::fs::create_dir(d).unwrap();
        put(d, "s1", a, b"alpha");
        put(d, "s1", b, b"bravX");
        assert!(!host_files_match(d, &m));
        // A file the model does not have.
        std::fs::remove_dir_all(d).unwrap();
        std::fs::create_dir(d).unwrap();
        put(d, "s1", a, b"alpha");
        put(d, "s1", b, b"bravo");
        put(d, "s1", InodeId::new(99).unwrap(), b"x");
        assert!(!host_files_match(d, &m));
    }

    #[test]
    fn stored_ops_rebuild_the_same_op() {
        let ino = InodeId::new(5).unwrap();
        for data in [
            vec![0u8; 1000],
            pattern(4097, 7),
            pattern(70_000, 250),
            vec![1, 2, 3],
            (0..200u8).collect(),
        ] {
            let call = Call {
                who: nerofs_core::principal::Principal::root(),
                op: Op::Write {
                    ino,
                    offset: 9,
                    data,
                    class: Durability::LocalDurable,
                },
            };
            let line = encode_op(&call);
            let stored = StoredOp::new(call.clone());
            assert_eq!(stored.op(), call);
            assert_eq!(decode_op(&line), call);
        }
        assert_eq!(bytes_kind(&pattern(100, 3)), BytesKind::Pattern(3));
        assert_eq!(bytes_kind(&[0; 65]), BytesKind::Zeros);
        assert_eq!(bytes_kind(&[0; 64]), BytesKind::Plain);
        assert_eq!(bytes_kind(&[255; 100]), BytesKind::Plain);
    }
}

/// Findings of the scrub that cannot be stored are found again: they must not hold up a shutdown.
#[test]
fn a_close_ends_although_findings_cannot_be_stored() {
    let dir = tempfile::tempdir().unwrap();
    let layout = Layout {
        journal: dir.path().join("journal"),
        meta: dir.path().join("meta"),
        data: dir.path().join("data"),
    };
    prepare(&layout);
    let v = open_default(&layout);
    v.pretend_damage(10).unwrap();
    // The room is asked for by path.
    std::fs::rename(&layout.meta, dir.path().join("moved")).unwrap();
    let (done, wait) = std::sync::mpsc::channel();
    std::thread::spawn(move || done.send(v.close().is_ok()));
    let closed = wait.recv_timeout(std::time::Duration::from_secs(60));
    assert_eq!(closed, Ok(true));
}
