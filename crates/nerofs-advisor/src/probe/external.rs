// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Mohamed-DN and NeroFS contributors
// Additional permission under AGPL-3.0 section 7: NeroFS Plugin Exception 1.0 (LICENSE-EXCEPTION.md)

//! Optional probes that run an external tool when it is installed: `bench.fio` and
//! `bench.network` (`iperf3`). A missing tool means a skipped probe with the reason.
//!
//! UNVERIFIED: the JSON shapes parsed here follow the fio and iperf3 documentation from memory
//! and were not checked against real tool output (neither tool is installed on the lab VM).
//! The parsers return an error, never a guess, when a field is missing.

use std::io::Read;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

use nerofs_core::{Error, ErrorKind, Result};
use serde_json::Value;

use super::{FioMode, Probe, ProbeCtx, Stage, skipped};
use crate::facts::{FactSet, FioResult, IperfResult};

/// Smallest fio file size worth running, in bytes.
const MIN_FIO_SIZE: u64 = 4 << 20;
/// fio jobs per store: `(name, rw mode, block size)`.
const FIO_JOBS: &[(&str, &str, &str)] = &[
    ("rand-read-4k", "randread", "4k"),
    ("rand-write-4k", "randwrite", "4k"),
    ("seq-write-1m", "write", "1m"),
];
/// Parallel fio jobs per job definition.
const FIO_NUMJOBS: u64 = 2;

/// Bytes fio reserves in the budget for files of `size` bytes: twice the size of every file of
/// every job (laying a file out writes it, and a job may write it again).
#[must_use]
pub fn fio_reservation(size: u64) -> u64 {
    2 * FIO_JOBS.len() as u64 * FIO_NUMJOBS * size
}

/// The size of one fio file on a store with byte cap `cap` and `remaining` budget left, or `None`
/// when fio would not fit. fio may reserve at most a quarter of the cap, so the built-in workload
/// keeps the rest; the size is a whole number of MiB. Pure, so the split is tested directly.
#[must_use]
pub fn fio_file_size(cap: u64, remaining: u64, mode: FioMode) -> Option<u64> {
    let allowance = (cap / 4).min(remaining);
    let size = (allowance / fio_reservation(1)) & !((1 << 20) - 1);
    let size = size.min(if mode == FioMode::Quick {
        32 << 20
    } else {
        128 << 20
    });
    (size >= MIN_FIO_SIZE).then_some(size)
}

/// The first executable called `name` in `PATH`.
#[must_use]
pub fn find_in_path(name: &str) -> Option<PathBuf> {
    let path = std::env::var_os("PATH")?;
    std::env::split_paths(&path)
        .map(|dir| dir.join(name))
        .find(|candidate| is_executable(candidate))
}

fn is_executable(p: &Path) -> bool {
    use std::os::unix::fs::PermissionsExt;
    std::fs::metadata(p).is_ok_and(|m| m.is_file() && m.permissions().mode() & 0o111 != 0)
}

/// Runs `cmd`, returns its standard output, and kills it after `timeout`.
fn run_capture(mut cmd: Command, timeout: Duration) -> Result<String> {
    let mut child = cmd
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()?;
    let mut stdout = child.stdout.take();
    // Drain the pipe on its own thread so a large output cannot block the child.
    let reader = std::thread::spawn(move || {
        let mut text = String::new();
        if let Some(out) = stdout.as_mut() {
            let _ = out.read_to_string(&mut text);
        }
        text
    });
    let started = Instant::now();
    let status = loop {
        if let Some(status) = child.try_wait()? {
            break status;
        }
        if started.elapsed() > timeout {
            let _ = child.kill();
            let _ = child.wait();
            let _ = reader.join();
            return Err(Error::new(ErrorKind::Io, "the external tool timed out"));
        }
        std::thread::sleep(Duration::from_millis(50));
    };
    let text = reader
        .join()
        .map_err(|_| Error::new(ErrorKind::Io, "reading the tool output failed"))?;
    if status.success() {
        Ok(text)
    } else {
        Err(Error::new(
            ErrorKind::Io,
            format!("the external tool exited with {status}"),
        ))
    }
}

fn number(v: &Value, path: &[&str]) -> Option<f64> {
    path.iter().try_fold(v, |cur, key| cur.get(*key))?.as_f64()
}

/// Parses `fio --output-format=json` for one group-reported job.
///
/// # Errors
///
/// [`ErrorKind::Corrupt`] when the text is not JSON or lacks the job's IOPS and bandwidth.
pub fn parse_fio_json(store: &str, job: &str, text: &str) -> Result<FioResult> {
    let bad = |what: &str| Error::new(ErrorKind::Corrupt, format!("fio output: {what}"));
    let root: Value = serde_json::from_str(text).map_err(|_| bad("not JSON"))?;
    let entry = root
        .get("jobs")
        .and_then(|j| j.get(0))
        .ok_or_else(|| bad("no jobs"))?;
    let dir = if job.contains("read") {
        "read"
    } else {
        "write"
    };
    let side = entry.get(dir).ok_or_else(|| bad("no read/write section"))?;
    let iops = number(side, &["iops"]).ok_or_else(|| bad("no iops"))?;
    let bw_bytes = number(side, &["bw_bytes"])
        .or_else(|| number(side, &["bw"]).map(|kib| kib * 1024.0))
        .ok_or_else(|| bad("no bandwidth"))?;
    Ok(FioResult {
        store: store.to_owned(),
        job: job.to_owned(),
        iops,
        bw_mb_s: bw_bytes / 1e6,
        clat_p99_us: number(side, &["clat_ns", "percentile", "99.000000"]).map(|ns| ns / 1000.0),
    })
}

/// Parses `iperf3 -J`.
///
/// # Errors
///
/// [`ErrorKind::Corrupt`] when the text is not JSON or has no `end.sum_sent`.
pub fn parse_iperf_json(text: &str) -> Result<IperfResult> {
    let bad = |what: &str| Error::new(ErrorKind::Corrupt, format!("iperf3 output: {what}"));
    let root: Value = serde_json::from_str(text).map_err(|_| bad("not JSON"))?;
    let sent = root
        .get("end")
        .and_then(|e| e.get("sum_sent"))
        .ok_or_else(|| bad("no end.sum_sent"))?;
    let bps = root
        .get("end")
        .and_then(|e| number(e, &["sum_received", "bits_per_second"]))
        .or_else(|| number(sent, &["bits_per_second"]))
        .ok_or_else(|| bad("no bits_per_second"))?;
    let retransmits = sent.get("retransmits").and_then(Value::as_u64).unwrap_or(0);
    Ok(IperfResult {
        mbit_s: bps / 1e6,
        retransmits,
        secs: number(sent, &["seconds"]).unwrap_or(0.0),
    })
}

/// `bench.fio`.
#[derive(Debug)]
pub struct FioProbe;

impl Probe for FioProbe {
    fn name(&self) -> &'static str {
        "bench.fio"
    }
    fn stage(&self) -> Stage {
        Stage::Bench
    }
    fn collect(&self, ctx: &ProbeCtx) -> Result<FactSet> {
        let runtime = match ctx.fio {
            FioMode::Off => return skipped("not requested (use --fio quick or --fio full)"),
            FioMode::Quick => 3,
            FioMode::Full => 10,
        };
        if ctx.scratch.is_empty() {
            return skipped("no --scratch directory");
        }
        let Some(fio) = find_in_path("fio") else {
            return skipped("fio is not installed (not found in PATH)");
        };
        let mut out = Vec::new();
        let mut refused = None;
        for dir in &ctx.scratch {
            // Each job lays out its files (a write) and may write them again: reserve twice the
            // size of every file of every job, within a quarter of the store's cap, so the
            // built-in workload keeps the rest of the budget (R-PA1-20).
            let Some(size) = fio_file_size(dir.budget().cap(), dir.budget().remaining(), ctx.fio)
            else {
                refused.get_or_insert(
                    "--max-bytes is too small for fio on a store (fio may use a quarter of it and needs about 48 MiB)",
                );
                continue;
            };
            if !dir.budget().try_reserve(fio_reservation(size)) {
                refused.get_or_insert("--max-bytes is too small for fio on a store");
                continue;
            }
            for (job, rw, bs) in FIO_JOBS {
                // fio's own names for its files. It removes them itself, unless it is killed.
                for number in 0..FIO_NUMJOBS {
                    dir.expect_file(&format!("{job}.{number}.0"))?;
                }
                let mut cmd = Command::new(&fio);
                cmd.arg(format!("--name={job}"))
                    .arg(format!("--directory={}", dir.path().display()))
                    .arg(format!("--rw={rw}"))
                    .arg(format!("--bs={bs}"))
                    .arg(format!("--size={size}"))
                    .arg(format!("--numjobs={FIO_NUMJOBS}"))
                    .arg(format!("--runtime={runtime}"))
                    .args([
                        "--ioengine=psync",
                        "--direct=1",
                        "--end_fsync=1",
                        "--unlink=1",
                        "--group_reporting",
                        "--output-format=json",
                    ]);
                let text = run_capture(cmd, Duration::from_secs(runtime + 120))?;
                out.push(parse_fio_json(dir.name(), job, &text)?);
            }
        }
        // Results already gathered for other stores are kept when one store is refused.
        if out.is_empty() {
            return skipped(refused.unwrap_or("fio produced no result"));
        }
        Ok(FactSet::Fio(out))
    }
}

/// A peer is `HOST` or `HOST:PORT` made of host-name characters only (never an option).
#[must_use]
pub fn valid_peer(peer: &str) -> bool {
    !peer.is_empty()
        && !peer.starts_with('-')
        && peer
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b':' | b'-' | b'[' | b']'))
}

/// `bench.network`.
#[derive(Debug)]
pub struct IperfProbe;

impl Probe for IperfProbe {
    fn name(&self) -> &'static str {
        "bench.network"
    }
    fn stage(&self) -> Stage {
        Stage::Bench
    }
    fn collect(&self, ctx: &ProbeCtx) -> Result<FactSet> {
        let Some(peer) = ctx.peer.as_deref() else {
            return skipped("no --peer given");
        };
        if !valid_peer(peer) {
            return skipped("--peer is not a host name or address");
        }
        let Some(iperf) = find_in_path("iperf3") else {
            return skipped("iperf3 is not installed (not found in PATH)");
        };
        let (host, port) = match peer.rsplit_once(':') {
            Some((h, p)) if !h.contains(':') && p.bytes().all(|b| b.is_ascii_digit()) => {
                (h, Some(p))
            }
            _ => (peer, None),
        };
        let mut cmd = Command::new(iperf);
        cmd.arg("-c").arg(host);
        if let Some(p) = port {
            cmd.arg("-p").arg(p);
        }
        cmd.arg("-t").arg(ctx.iperf_secs.to_string()).arg("-J");
        let text = run_capture(cmd, Duration::from_secs(u64::from(ctx.iperf_secs) + 30))?;
        Ok(FactSet::Iperf(parse_iperf_json(&text)?))
    }
}
