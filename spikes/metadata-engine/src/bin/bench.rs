// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Mohamed-DN and NeroFS contributors
// Additional permission under AGPL-3.0 section 7: NeroFS Plugin Exception 1.0 (LICENSE-EXCEPTION.md)

//! Metadata engine benchmark (WP-1.3b, `plan/phase-1/WP-1.3.md`).
//!
//! `bench <engine> <empty dir> full [files]` runs create (with 64 concurrent readers), rename,
//! readdir and delete phases and prints `RESULT` lines.
//! `bench <engine> <empty dir> crash [kills]` repeatedly starts a writer child, kills it with
//! SIGKILL at a random moment, reopens, times the open and checks the state is a committed prefix.

use std::collections::HashSet;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::time::{Duration, Instant};

use nerofs_core::id::Lsn;
use nerofs_metadata_spike::{Bench, with_engine};

const DIRS: u64 = 10_000;
const FILE_BASE: u64 = 1_000_000;
const BATCH: u64 = 1_000;
const CHECKPOINT_EVERY: u64 = 100_000;
const READERS: usize = 64;
const SAMPLES_PER_READER: usize = 200_000;

struct Rng(u64);

impl Rng {
    fn next(&mut self) -> u64 {
        // xorshift64*
        self.0 ^= self.0 >> 12;
        self.0 ^= self.0 << 25;
        self.0 ^= self.0 >> 27;
        self.0.wrapping_mul(0x2545_F491_4F6C_DD1D)
    }
    fn below(&mut self, n: u64) -> u64 {
        self.next() % n.max(1)
    }
}

fn inode_key(ino: u64) -> Vec<u8> {
    let mut k = vec![b'I'];
    k.extend_from_slice(&ino.to_be_bytes());
    k
}

fn dirent_key(parent: u64, ino: u64) -> Vec<u8> {
    let mut k = vec![b'D'];
    k.extend_from_slice(&parent.to_be_bytes());
    k.extend_from_slice(format!("file-{ino}.dat").as_bytes());
    k
}

fn inode_val(ino: u64, parent: u64, generation: u64) -> Vec<u8> {
    let mut v = Vec::with_capacity(200);
    v.extend_from_slice(&ino.to_be_bytes());
    v.extend_from_slice(&parent.to_be_bytes());
    v.extend_from_slice(&generation.to_be_bytes());
    let fill = (ino % 251) as u8;
    v.resize(200, fill);
    v
}

fn parent_of(i: u64) -> u64 {
    1 + (i % DIRS)
}

fn file_ops(i: u64) -> [(Vec<u8>, Option<Vec<u8>>); 2] {
    let ino = FILE_BASE + i;
    let parent = parent_of(i);
    [
        (inode_key(ino), Some(inode_val(ino, parent, 0))),
        (dirent_key(parent, ino), Some(ino.to_be_bytes().to_vec())),
    ]
}

fn dir_size(p: &Path) -> u64 {
    let mut total = 0;
    if let Ok(rd) = std::fs::read_dir(p) {
        for e in rd.flatten() {
            match e.metadata() {
                Ok(m) if m.is_dir() => total += dir_size(&e.path()),
                Ok(m) => total += m.len(),
                Err(_) => {}
            }
        }
    }
    total
}

fn pct(sorted: &[u64], p: f64) -> u64 {
    if sorted.is_empty() {
        return 0;
    }
    let idx = ((sorted.len() as f64 - 1.0) * p).round() as usize;
    sorted[idx.min(sorted.len() - 1)]
}

fn result(engine: &str, metric: &str, value: impl std::fmt::Display) {
    println!("RESULT engine={engine} metric={metric} value={value}");
}

fn apply(e: &dyn Bench, ops: &[(Vec<u8>, Option<Vec<u8>>)], lsn: u64, cp: bool) {
    e.apply(ops, Lsn::new(lsn), cp).expect("apply");
}

fn full(engine: &str, dir: &Path, files: u64) -> nerofs_core::Result<()> {
    with_engine(engine, dir, &mut |e| {
        let mut lsn = 0u64;
        // directories
        let mut ops = Vec::new();
        for d in 1..=DIRS {
            ops.push((inode_key(d), Some(inode_val(d, 0, 0))));
            if ops.len() as u64 >= BATCH * 2 {
                lsn += ops.len() as u64;
                apply(e, &ops, lsn, false);
                ops.clear();
            }
        }
        lsn += ops.len() as u64;
        apply(e, &ops, lsn, true);

        // 1 + 2: create with concurrent readers
        let created = Arc::new(AtomicU64::new(0));
        let done = Arc::new(AtomicBool::new(false));
        let readers_n: usize = std::env::var("NEROFS_BENCH_READERS")
            .ok()
            .and_then(|v| v.parse().ok())
            .unwrap_or(READERS);
        result(engine, "stat_readers", readers_n);
        let (write_secs, mut lat) = std::thread::scope(|s| {
            let readers: Vec<_> = (0..readers_n)
                .map(|t| {
                    let (created, done) = (Arc::clone(&created), Arc::clone(&done));
                    s.spawn(move || {
                        let mut rng = Rng(0x9E37_79B9 ^ (t as u64 + 1));
                        let mut samples = Vec::with_capacity(SAMPLES_PER_READER);
                        let mut n = 0u64;
                        while !done.load(Ordering::Relaxed) {
                            let c = created.load(Ordering::Acquire);
                            if c == 0 {
                                std::thread::yield_now();
                                continue;
                            }
                            let i = rng.below(c);
                            let t0 = Instant::now();
                            let v = e.get(&inode_key(FILE_BASE + i)).expect("get");
                            let ns = t0.elapsed().as_nanos() as u64;
                            assert!(v.is_some(), "file {i} missing");
                            n += 1;
                            if samples.len() < SAMPLES_PER_READER {
                                samples.push(ns);
                            } else {
                                let j = rng.below(n) as usize;
                                if j < SAMPLES_PER_READER {
                                    samples[j] = ns;
                                }
                            }
                        }
                        (samples, n)
                    })
                })
                .collect();
            let t0 = Instant::now();
            let mut ops = Vec::with_capacity((BATCH * 2) as usize);
            for i in 0..files {
                ops.extend(file_ops(i));
                if (i + 1) % BATCH == 0 || i + 1 == files {
                    lsn += ops.len() as u64 / 2;
                    let cp = (i + 1) % CHECKPOINT_EVERY == 0;
                    apply(e, &ops, lsn, cp);
                    ops.clear();
                    created.store(i + 1, Ordering::Release);
                }
            }
            let secs = t0.elapsed().as_secs_f64();
            done.store(true, Ordering::Relaxed);
            let mut all = Vec::new();
            let mut reads = 0;
            for r in readers {
                let (s, n) = r.join().expect("reader");
                all.extend(s);
                reads += n;
            }
            result(engine, "stat_reads_total", reads);
            (secs, all)
        });
        result(
            engine,
            "create_ops_per_s",
            format!("{:.0}", files as f64 / write_secs),
        );
        result(engine, "create_secs", format!("{write_secs:.2}"));
        lat.sort_unstable();
        result(
            engine,
            "stat_p50_us",
            format!("{:.1}", pct(&lat, 0.50) as f64 / 1000.0),
        );
        result(
            engine,
            "stat_p99_us",
            format!("{:.1}", pct(&lat, 0.99) as f64 / 1000.0),
        );
        result(
            engine,
            "stat_p999_us",
            format!("{:.1}", pct(&lat, 0.999) as f64 / 1000.0),
        );
        apply(e, &[], lsn, true);
        result(engine, "disk_after_create_mib", dir_size(dir) / (1 << 20));

        // 3: rename 100 000 files across directories
        let mut rng = Rng(42);
        let mut parents: Vec<u32> = (0..files).map(|i| parent_of(i) as u32).collect();
        let renames = 100_000.min(files);
        let t0 = Instant::now();
        let mut ops = Vec::new();
        for n in 0..renames {
            let i = rng.below(files);
            let ino = FILE_BASE + i;
            let old = u64::from(parents[i as usize]);
            let new = 1 + rng.below(DIRS);
            ops.push((dirent_key(old, ino), None));
            ops.push((dirent_key(new, ino), Some(ino.to_be_bytes().to_vec())));
            ops.push((inode_key(ino), Some(inode_val(ino, new, 1))));
            parents[i as usize] = new as u32;
            if (n + 1) % BATCH == 0 || n + 1 == renames {
                lsn += BATCH;
                apply(e, &ops, lsn, false);
                ops.clear();
            }
        }
        let secs = t0.elapsed().as_secs_f64();
        result(
            engine,
            "rename_ops_per_s",
            format!("{:.0}", renames as f64 / secs),
        );

        // 4: readdir 1 000 directories with a 128-entry cursor
        let mut times = Vec::new();
        let mut entries = 0u64;
        for _ in 0..1000 {
            let d = 1 + rng.below(DIRS);
            let mut prefix = vec![b'D'];
            prefix.extend_from_slice(&d.to_be_bytes());
            let t0 = Instant::now();
            let mut after: Option<Vec<u8>> = None;
            loop {
                let page = e.list(&prefix, after.as_deref(), 128).expect("list");
                entries += page.len() as u64;
                if page.len() < 128 {
                    break;
                }
                after = page.last().map(|(k, _)| k.clone());
            }
            times.push(t0.elapsed().as_nanos() as u64);
        }
        times.sort_unstable();
        result(
            engine,
            "readdir_p50_us",
            format!("{:.1}", pct(&times, 0.5) as f64 / 1000.0),
        );
        result(
            engine,
            "readdir_p99_us",
            format!("{:.1}", pct(&times, 0.99) as f64 / 1000.0),
        );
        result(engine, "readdir_entries", entries);

        // 5: delete 100 000 distinct files
        let mut gone = HashSet::new();
        let deletes = 100_000.min(files);
        let t0 = Instant::now();
        let mut ops = Vec::new();
        while (gone.len() as u64) < deletes {
            let i = rng.below(files);
            if !gone.insert(i) {
                continue;
            }
            let ino = FILE_BASE + i;
            ops.push((inode_key(ino), None));
            ops.push((dirent_key(u64::from(parents[i as usize]), ino), None));
            if ops.len() as u64 >= BATCH * 2 || gone.len() as u64 == deletes {
                lsn += ops.len() as u64 / 2;
                apply(e, &ops, lsn, false);
                ops.clear();
            }
        }
        let secs = t0.elapsed().as_secs_f64();
        result(
            engine,
            "delete_ops_per_s",
            format!("{:.0}", deletes as f64 / secs),
        );
        apply(e, &[], lsn, true);
        result(engine, "disk_after_delete_mib", dir_size(dir) / (1 << 20));
        Ok(())
    })
}

/// Files stay alive for this many operations, then the operation `n` deletes file
/// `n - KEEP` (so crashes also exercise deletes, G2 finding 5d).
const KEEP: u64 = 100_000;

/// Child: operation `n` creates file `n` and deletes file `n - KEEP`; applied LSN = number of
/// operations. Prints `CP <lsn>` after every checkpoint commit returned.
fn crash_child(engine: &str, dir: &Path) -> nerofs_core::Result<()> {
    use std::io::Write;
    with_engine(engine, dir, &mut |e| {
        let mut next = e.applied()?.get();
        let mut out = std::io::stdout().lock();
        loop {
            let mut ops = Vec::with_capacity((BATCH * 3) as usize);
            for i in next..next + BATCH {
                ops.extend(file_ops(i));
                if let Some(old) = i.checked_sub(KEEP) {
                    let ino = FILE_BASE + old;
                    ops.push((inode_key(ino), None));
                    ops.push((dirent_key(parent_of(old), ino), None));
                }
            }
            next += BATCH;
            let checkpoint = next % CHECKPOINT_EVERY == 0;
            apply(e, &ops, next, checkpoint);
            if checkpoint {
                let _ = writeln!(out, "CP {next}");
                let _ = out.flush();
            }
        }
    })
}

/// Whether file `i` must exist after `l` operations.
fn alive(i: u64, l: u64) -> bool {
    i < l && i + KEEP >= l
}

fn crash(engine: &str, dir: &Path, kills: u64) -> nerofs_core::Result<()> {
    let exe = std::env::current_exe().expect("exe");
    let mut rng = Rng(7);
    let mut worst_open = Duration::ZERO;
    let mut total_open = Duration::ZERO;
    let mut max_lsn = 0;
    let mut last_checkpoint = 0u64;
    let mut files_checked = 0u64;
    for k in 0..kills {
        let mut child = Command::new(&exe)
            .args([engine, &dir.to_string_lossy(), "crash-child"])
            .stdout(Stdio::piped())
            .spawn()
            .expect("spawn");
        let stdout = child.stdout.take().expect("stdout");
        let reader = std::thread::spawn(move || {
            use std::io::BufRead;
            let mut cp = 0u64;
            for line in std::io::BufReader::new(stdout)
                .lines()
                .map_while(Result::ok)
            {
                if let Some(v) = line.strip_prefix("CP ").and_then(|v| v.parse().ok()) {
                    cp = cp.max(v);
                }
            }
            cp
        });
        std::thread::sleep(Duration::from_millis(300 + rng.below(2500)));
        // A child that already died (apply error, LSN conflict) would make this kill vacuous.
        assert!(
            child.try_wait().expect("try_wait").is_none(),
            "kill {k}: the writer exited before the kill"
        );
        child.kill().expect("kill");
        child.wait().expect("wait");
        last_checkpoint = last_checkpoint.max(reader.join().expect("reader"));
        let t0 = Instant::now();
        with_engine(engine, dir, &mut |e| {
            let l = e.applied()?.get();
            let open = t0.elapsed();
            worst_open = worst_open.max(open);
            total_open += open;
            max_lsn = max_lsn.max(l);
            assert!(
                l % BATCH == 0,
                "kill {k}: applied LSN {l} is not a batch boundary"
            );
            assert!(
                l >= last_checkpoint,
                "kill {k}: state {l} is before the last checkpoint {last_checkpoint}"
            );
            // The last two batches around L are checked exhaustively; the rest is sampled.
            let mut probes: Vec<u64> = (l.saturating_sub(2 * BATCH)..l + BATCH).collect();
            // and the deletes of the same batches
            probes.extend(l.saturating_sub(KEEP + 2 * BATCH)..l.saturating_sub(KEEP) + BATCH);
            probes.extend((0..2000).map(|_| rng.below(l.max(1) + KEEP)));
            probes.extend([0, l.saturating_sub(KEEP), l.saturating_sub(KEEP + 1)]);
            for i in probes {
                let ino = FILE_BASE + i;
                let want = alive(i, l);
                let inode = e.get(&inode_key(ino))?.is_some();
                let dirent = e.get(&dirent_key(parent_of(i), ino))?.is_some();
                assert!(
                    inode == want && dirent == want,
                    "kill {k}: file {i} at applied LSN {l}: inode {inode}, dirent {dirent}, expected {want}"
                );
                files_checked += 1;
            }
            Ok(())
        })?;
    }
    assert!(max_lsn > 0, "the writer never made progress");
    assert!(last_checkpoint > 0, "no checkpoint was ever reported");
    result(engine, "crash_kills", kills);
    result(engine, "crash_max_open_ms", worst_open.as_millis());
    result(
        engine,
        "crash_avg_open_ms",
        (total_open / kills.max(1) as u32).as_millis(),
    );
    result(engine, "crash_final_lsn", max_lsn);
    result(engine, "crash_last_checkpoint", last_checkpoint);
    result(engine, "crash_files_checked", files_checked);
    result(engine, "crash_prefix_violations", 0);
    Ok(())
}

fn main() {
    let args: Vec<String> = std::env::args().collect();
    if args.len() < 4 {
        eprintln!("usage: bench <engine> <dir> full [files] | crash [kills] | crash-child");
        std::process::exit(2);
    }
    let (engine, dir, mode) = (&args[1], PathBuf::from(&args[2]), args[3].as_str());
    let n: Option<u64> = args.get(4).and_then(|v| v.parse().ok());
    std::fs::create_dir_all(&dir).expect("mkdir");
    let r = match mode {
        "full" => full(engine, &dir, n.unwrap_or(1_000_000)),
        "crash" => crash(engine, &dir, n.unwrap_or(20)),
        "crash-child" => crash_child(engine, &dir),
        _ => {
            eprintln!("unknown mode {mode}");
            std::process::exit(2);
        }
    };
    if let Err(e) = r {
        eprintln!("bench failed: {e}");
        std::process::exit(1);
    }
}
