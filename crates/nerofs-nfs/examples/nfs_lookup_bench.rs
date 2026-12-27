// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Mohamed-DN and NeroFS contributors
// Additional permission under AGPL-3.0 section 7: NeroFS Plugin Exception 1.0 (LICENSE-EXCEPTION.md)

//! NFSv3 client that times LOOKUP against a running server (WP-2.6, the lookup half of T-B4).
//! Not shipped; run through `tools/bench/nfs_lookup.py`, which starts the server and alternates the
//! plain and the encrypted dataset.
//!
//! ```text
//! nfs_lookup_bench populate|warm|lookup|list --server IP:PORT --export NAME --files N --dirs N
//!                  --threads N [--secs N] [--seed N] [--server-pid PID]
//!                  [--page BYTES] [--creators N]
//! ```
//!
//! - `populate`: creates `--dirs` directories and `--files` empty files. A lookup reads the
//!   directory entry and the attributes, never the content.
//! - `warm`: looks up every file once.
//! - `lookup`: looks up files in a random order for `--secs` seconds.
//! - `list`: opens whole directories for `--secs` seconds, as a file manager does: READDIRPLUS to the
//!   end, with replies of up to `--page` bytes (64 KiB). One operation is one directory. Every listing
//!   must hold every file of `populate` once, with its mode. Meanwhile `--creators` more connections
//!   create files in the first directory; they stay there, so start each such run from a fresh data
//!   set. With creators, a second row tells how fast they were.
//!
//! Every thread has its own connection and one call in flight, like a program that waits for each
//! answer. There is no client cache: every lookup reaches the server, unlike with a mounted file
//! system. The mode in every answer is compared with the one the file was created with; a wrong
//! answer stops the program.
//!
//! Output: `ops,seconds,ops_per_s,p50_us,p99_us,max_us,server_cpu_us_per_op`. The last value
//! covers all threads of the server process and is empty without `--server-pid` or with `--creators`.

#![allow(
    clippy::disallowed_methods,
    clippy::disallowed_types,
    reason = "a benchmark program, not production code: it times with Instant and reads /proc"
)]

use std::error::Error;
use std::io::{Read as _, Write as _};
use std::net::{SocketAddr, TcpStream};
use std::sync::Mutex;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::time::{Duration, Instant};

use nerofs_nfs::record::frame;
use nerofs_nfs::rpc::{encode_auth_sys, encode_call};
use nerofs_nfs::xdr::{XdrReader, XdrWriter};

type Res<T> = Result<T, Box<dyn Error + Send + Sync>>;

const MOUNT: u32 = 100_005;
const NFS: u32 = 100_003;
const MNT: u32 = 1;
const LOOKUP: u32 = 3;
const CREATE: u32 = 8;
const MKDIR: u32 = 9;
const READDIRPLUS: u32 = 17;
/// An ordinary user: the server checks its permission on every lookup.
const UID: u32 = 1000;
/// `utime`/`stime` ticks per second in `/proc/<pid>/stat` (USER_HZ, 100 on x86-64 and aarch64).
const USER_HZ: f64 = 100.0;

struct Args {
    job: String,
    server: SocketAddr,
    export: String,
    files: u64,
    dirs: u64,
    threads: u64,
    secs: u64,
    seed: u64,
    server_pid: Option<u32>,
    page: u32,
    creators: u64,
}

impl Args {
    fn parse(argv: &[String]) -> Res<Self> {
        let (job, rest) = argv
            .split_first()
            .ok_or("usage: see the module docs of nfs_lookup_bench")?;
        let mut server = None;
        let mut a = Self {
            job: job.clone(),
            server: SocketAddr::from(([127, 0, 0, 1], 0)),
            export: String::new(),
            files: 0,
            dirs: 0,
            threads: 1,
            secs: 3,
            seed: 1,
            server_pid: None,
            page: 64 * 1024,
            creators: 0,
        };
        for pair in rest.chunks(2) {
            let [key, value] = pair else {
                return Err(format!("option {pair:?} needs a value").into());
            };
            match key.as_str() {
                "--server" => server = Some(value.parse()?),
                "--export" => a.export.clone_from(value),
                "--files" => a.files = value.parse()?,
                "--dirs" => a.dirs = value.parse()?,
                "--threads" => a.threads = value.parse()?,
                "--secs" => a.secs = value.parse()?,
                "--seed" => a.seed = value.parse()?,
                "--server-pid" => a.server_pid = Some(value.parse()?),
                "--page" => a.page = value.parse()?,
                "--creators" => a.creators = value.parse()?,
                _ => return Err(format!("unknown option {key}").into()),
            }
        }
        a.server = server.ok_or("--server is required")?;
        if a.export.is_empty() || a.threads == 0 || a.secs == 0 || a.dirs == 0 || a.files == 0 {
            return Err("--export, --files, --dirs, --threads and --secs are required".into());
        }
        if !a.files.is_multiple_of(a.dirs) {
            return Err("--files must be a multiple of --dirs".into());
        }
        Ok(a)
    }
}

/// SplitMix64 output function: a stateless pseudo-random value per index.
fn mix(n: u64) -> u64 {
    let mut z = n.wrapping_add(0x9e37_79b9_7f4a_7c15);
    z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
    z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
    z ^ (z >> 31)
}

fn dir_name(d: u64) -> String {
    format!("d{d:06}")
}

fn file_name(i: u64) -> String {
    format!("f{i:08}")
}

/// Nine bits that depend on the index: an answer for another file is almost always noticed.
fn mode_of_file(i: u64) -> u32 {
    (mix(i) & 0o777) as u32
}

/// One connection.
struct Client {
    stream: TcpStream,
    xid: u32,
    cred: Vec<u8>,
}

impl Client {
    fn connect(a: &Args) -> Res<Self> {
        let stream = TcpStream::connect(a.server)?;
        stream.set_nodelay(true)?;
        stream.set_read_timeout(Some(Duration::from_secs(60)))?;
        Ok(Self {
            stream,
            xid: 1,
            cred: encode_auth_sys(1, b"bench", UID, UID, &[]),
        })
    }

    /// Sends one call and returns the results after the status word, which must be 0.
    fn call(&mut self, program: u32, procedure: u32, args: &[u8]) -> Res<Vec<u8>> {
        self.xid = self.xid.wrapping_add(1);
        let call = encode_call(self.xid, program, 3, procedure, (1, &self.cred), args);
        self.stream.write_all(&frame(&call)?)?;
        let mut mark = [0u8; 4];
        self.stream.read_exact(&mut mark)?;
        let mark = u32::from_be_bytes(mark);
        if mark & 0x8000_0000 == 0 {
            return Err("a reply in more than one fragment".into());
        }
        let mut body = vec![0u8; usize::try_from(mark & 0x7fff_ffff)?];
        self.stream.read_exact(&mut body)?;
        let mut r = XdrReader::new(&body);
        // xid, REPLY, MSG_ACCEPTED, verifier flavor and length, SUCCESS.
        let head = [r.u32()?, r.u32()?, r.u32()?, r.u32()?, r.u32()?, r.u32()?];
        if head != [self.xid, 1, 0, 0, 0, 0] {
            return Err(format!("unexpected reply header {head:?}").into());
        }
        match r.u32()? {
            0 => Ok(r.rest().to_vec()),
            status => {
                Err(format!("procedure {procedure} of {program} answered status {status}").into())
            }
        }
    }

    fn mount(&mut self, export: &str) -> Res<Vec<u8>> {
        let mut w = XdrWriter::new();
        w.string(format!("/{export}").as_bytes());
        let rest = self.call(MOUNT, MNT, &w.finish()?)?;
        Ok(XdrReader::new(&rest).opaque(64)?.to_vec())
    }

    /// LOOKUP: the handle and the permission bits.
    fn lookup(&mut self, dir: &[u8], name: &str) -> Res<(Vec<u8>, u32)> {
        let mut w = XdrWriter::new();
        w.opaque(dir).string(name.as_bytes());
        let rest = self.call(NFS, LOOKUP, &w.finish()?)?;
        let mut r = XdrReader::new(&rest);
        let handle = r.opaque(64)?.to_vec();
        if !r.bool()? {
            return Err("a lookup answered without attributes".into());
        }
        let _type = r.u32()?;
        Ok((handle, r.u32()? & 0o7777))
    }

    /// READDIRPLUS to the end of a directory: calls `each` with the name and the permission bits.
    fn list(&mut self, dir: &[u8], page: u32, mut each: impl FnMut(&[u8], u32)) -> Res<()> {
        let (mut cookie, mut verifier) = (0u64, vec![0u8; 8]);
        loop {
            let mut w = XdrWriter::new();
            w.opaque(dir).u64(cookie).fixed_opaque(&verifier);
            w.u32(page).u32(page);
            let rest = self.call(NFS, READDIRPLUS, &w.finish()?)?;
            let mut r = XdrReader::new(&rest);
            if r.bool()? {
                r.fixed_opaque(84)?;
            }
            verifier = r.fixed_opaque(8)?.to_vec();
            while r.bool()? {
                let _fileid = r.u64()?;
                let name = r.opaque(255)?;
                cookie = r.u64()?;
                if !r.bool()? {
                    return Err("an entry without attributes".into());
                }
                let mut attr = XdrReader::new(r.fixed_opaque(84)?);
                let _type = attr.u32()?;
                each(name, attr.u32()? & 0o7777);
                if r.bool()? {
                    r.opaque(64)?;
                }
            }
            if r.bool()? {
                return Ok(());
            }
        }
    }

    /// MKDIR, or CREATE in GUARDED mode: fails if the name exists.
    fn make(&mut self, procedure: u32, dir: &[u8], name: &str, mode: u32) -> Res<()> {
        let mut w = XdrWriter::new();
        w.opaque(dir).string(name.as_bytes());
        if procedure == CREATE {
            w.u32(1);
        }
        // sattr3: the mode only.
        w.bool(true).u32(mode);
        w.bool(false).bool(false).bool(false).u32(0).u32(0);
        self.call(NFS, procedure, &w.finish()?)?;
        Ok(())
    }
}

/// CPU seconds used so far by a process, all threads.
fn cpu_seconds(pid: u32) -> Res<f64> {
    let stat = std::fs::read_to_string(format!("/proc/{pid}/stat"))?;
    // The command name may hold spaces: the fixed fields start after its closing parenthesis,
    // with field 3; utime and stime are fields 14 and 15.
    let (_, after) = stat.rsplit_once(')').ok_or("malformed stat")?;
    let mut ticks = 0u64;
    for field in after.split_whitespace().skip(11).take(2) {
        ticks += field.parse::<u64>()?;
    }
    Ok(ticks as f64 / USER_HZ)
}

/// Runs `op(client, n)` for n = 0, 1, 2, … on one connection per thread, until `limit` calls were
/// handed out or the time is over. Returns the seconds and the sorted latencies in microseconds.
/// All connections are open before the clock starts.
fn load<F>(a: &Args, limit: u64, time: Option<Duration>, op: F) -> Res<(f64, Vec<f64>)>
where
    F: Fn(&mut Client, u64) -> Res<()> + Sync,
{
    let mut clients = Vec::new();
    for _ in 0..a.threads {
        let mut c = Client::connect(a)?;
        c.mount(&a.export)?;
        clients.push(c);
    }
    let next = AtomicU64::new(0);
    let failed = AtomicBool::new(false);
    let all = Mutex::new(Vec::new());
    let start = Instant::now();
    let work = |mut c: Client| -> Res<()> {
        let mut lat = Vec::new();
        while !failed.load(Ordering::Relaxed) && time.is_none_or(|t| start.elapsed() < t) {
            let n = next.fetch_add(1, Ordering::Relaxed);
            if n >= limit {
                break;
            }
            let t = Instant::now();
            if let Err(e) = op(&mut c, n) {
                // Stop the other threads: one failed call invalidates the run.
                failed.store(true, Ordering::Relaxed);
                return Err(e);
            }
            lat.push(t.elapsed().as_secs_f64() * 1e6);
        }
        all.lock()
            .map_err(|_| "a worker thread panicked")?
            .append(&mut lat);
        Ok(())
    };
    let work = &work;
    std::thread::scope(|s| {
        let handles: Vec<_> = clients
            .into_iter()
            .map(|c| s.spawn(move || work(c)))
            .collect();
        handles.into_iter().try_for_each(|h| {
            h.join()
                .unwrap_or_else(|_| Err("a worker thread panicked".into()))
        })
    })?;
    let seconds = start.elapsed().as_secs_f64();
    let mut lat = all.into_inner().map_err(|_| "a worker thread panicked")?;
    lat.sort_unstable_by(f64::total_cmp);
    Ok((seconds, lat))
}

fn print_row(seconds: f64, lat: &[f64], server_cpu_s: Option<f64>) {
    let ops = lat.len() as f64;
    let at = |p: f64| {
        let i = (lat.len().saturating_sub(1) as f64 * p).round() as usize;
        lat.get(i).copied().unwrap_or(0.0)
    };
    println!(
        "{},{seconds:.6},{:.2},{:.2},{:.2},{:.2},{}",
        lat.len(),
        ops / seconds,
        at(0.50),
        at(0.99),
        at(1.0),
        server_cpu_s.map_or(String::new(), |s| format!("{:.3}", s * 1e6 / ops)),
    );
}

/// The job `list`.
fn list(a: &Args, dirs: &[Vec<u8>]) -> Res<()> {
    let per_dir = a.files / a.dirs;
    let one = |c: &mut Client, n: u64| -> Res<()> {
        let d = mix(n ^ mix(a.seed)) % a.dirs;
        let dir = dirs.get(usize::try_from(d)?).ok_or("no such directory")?;
        let (first, mut seen, mut wrong) = (d * per_dir, 0u64, false);
        let mut found = vec![false; usize::try_from(per_dir)?];
        c.list(dir, a.page, |name, mode| {
            // Files of the creators have other names.
            let number = std::str::from_utf8(name)
                .ok()
                .and_then(|n| n.strip_prefix('f')?.parse::<u64>().ok());
            if let Some(i) = number {
                let slot = i
                    .checked_sub(first)
                    .and_then(|k| found.get_mut(usize::try_from(k).ok()?));
                match slot {
                    Some(f) if !*f && mode == mode_of_file(i) => *f = true,
                    _ => wrong = true,
                }
                seen += 1;
            }
        })?;
        if wrong || seen != per_dir {
            return Err(format!("directory {d}: {seen} files listed, or a wrong one").into());
        }
        Ok(())
    };
    let cpu = |pid: Option<u32>| pid.map(cpu_seconds).transpose();
    let time = Duration::from_secs(a.secs);
    let before = cpu(a.server_pid)?;
    let (seconds, lat, made) = std::thread::scope(|s| -> Res<_> {
        let creators = (a.creators > 0).then(|| {
            s.spawn(|| {
                let c = Args {
                    export: a.export.clone(),
                    job: a.job.clone(),
                    threads: a.creators,
                    ..*a
                };
                let dir = dirs.first().ok_or("no such directory")?;
                load(&c, u64::MAX, Some(time), |c, n| {
                    c.make(CREATE, dir, &format!("new{:x}-{n}", a.seed), 0o600)
                })
            })
        });
        let (seconds, lat) = load(a, u64::MAX, Some(time), one)?;
        let made = creators
            .map(|h| {
                h.join()
                    .unwrap_or_else(|_| Err("a creator thread panicked".into()))
            })
            .transpose()?;
        Ok((seconds, lat, made))
    })?;
    let used = cpu(a.server_pid)?
        .zip(before)
        .map(|(end, start)| end - start);
    // The server worked for the creators too, so no CPU time per listing with them.
    print_row(seconds, &lat, used.filter(|_| made.is_none()));
    if let Some((seconds, lat)) = made {
        print_row(seconds, &lat, None);
    }
    Ok(())
}

fn run(a: &Args) -> Res<()> {
    let mut first = Client::connect(a)?;
    let root = first.mount(&a.export)?;
    if a.job == "populate" {
        for d in 0..a.dirs {
            first.make(MKDIR, &root, &dir_name(d), 0o755)?;
        }
    }
    let dirs = (0..a.dirs)
        .map(|d| Ok(first.lookup(&root, &dir_name(d))?.0))
        .collect::<Res<Vec<_>>>()?;
    let per_dir = a.files / a.dirs;
    let home = |i: u64| -> Res<&Vec<u8>> {
        Ok(dirs
            .get(usize::try_from(i / per_dir)?)
            .ok_or("no such directory")?)
    };
    let check = |c: &mut Client, i: u64| -> Res<()> {
        let (_, mode) = c.lookup(home(i)?, &file_name(i))?;
        if mode == mode_of_file(i) {
            Ok(())
        } else {
            Err(format!("file {i} has mode {mode:o}, not {:o}", mode_of_file(i)).into())
        }
    };
    let (seconds, lat) = match a.job.as_str() {
        "populate" => load(a, a.files, None, |c, i| {
            c.make(CREATE, home(i)?, &file_name(i), mode_of_file(i))
        })?,
        "warm" => load(a, a.files, None, check)?,
        "lookup" => {
            let cpu = |pid: Option<u32>| pid.map(cpu_seconds).transpose();
            let before = cpu(a.server_pid)?;
            let (seconds, lat) = load(a, u64::MAX, Some(Duration::from_secs(a.secs)), |c, n| {
                check(c, mix(n ^ mix(a.seed)) % a.files)
            })?;
            let used = cpu(a.server_pid)?
                .zip(before)
                .map(|(end, start)| end - start);
            print_row(seconds, &lat, used);
            return Ok(());
        }
        "list" => return list(a, &dirs),
        other => return Err(format!("unknown job {other}").into()),
    };
    print_row(seconds, &lat, None);
    Ok(())
}

fn main() -> Res<()> {
    let argv: Vec<String> = std::env::args().skip(1).collect();
    run(&Args::parse(&argv)?)
}
