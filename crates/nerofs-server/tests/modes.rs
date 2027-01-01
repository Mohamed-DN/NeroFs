// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Mohamed-DN and NeroFS contributors
// Additional permission under AGPL-3.0 section 7: NeroFS Plugin Exception 1.0 (LICENSE-EXCEPTION.md)

//! Black-box tests of the storage modes a configuration file can switch on: native, object,
//! encrypted object (`local-file` and OpenBao key holders) and object with an S3 copy.
//!
//! Every test runs the real `nerofs-server` binary and talks NFSv3 to it over TCP. The S3 store
//! and the OpenBao server are small stand-ins inside this file: they show that the server sends
//! and expects the right requests, not that a certain product accepts them.
//!
//! Every server runs at log level `debug`, and whenever one ends, everything it printed is
//! searched for the secrets of the test.
#![cfg(target_os = "linux")]
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    reason = "test helpers; a failure is a failed test"
)]

use std::collections::BTreeMap;
use std::io::{BufRead, BufReader, Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

use nerofs_core::config::Config;
use nerofs_nfs::record::frame;
use nerofs_nfs::rpc::{encode_auth_sys, encode_call};
use nerofs_nfs::xdr::{XdrReader, XdrWriter};
use nerofs_security::keyholder::openbao::{base64_decode, base64_encode};
use nerofs_server::NfsStack;

#[path = "modes/backup_image.rs"]
mod backup_image;
#[path = "modes/key_copies.rs"]
mod key_copies;
#[path = "modes/limits.rs"]
mod limits;
#[path = "modes/many_changes.rs"]
mod many_changes;

/// In every file name the workload makes.
const NAME_MARK: &str = "PLAINNAMEq7";
/// In the content of every file the workload makes.
const DATA_MARK: &str = "PLAINDATAq7-this-must-not-be-readable";
/// For everything that is expected to happen soon, on a busy machine.
const SOON: Duration = Duration::from_secs(60);
const MIB: usize = 1 << 20;

fn lock<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    m.lock().unwrap_or_else(PoisonError::into_inner)
}

fn wait_until(what: &str, mut done: impl FnMut() -> bool) {
    let deadline = Instant::now() + SOON;
    while !done() {
        assert!(Instant::now() < deadline, "timed out: {what}");
        std::thread::sleep(Duration::from_millis(20));
    }
}

// ---- NFSv3 client ---------------------------------------------------------------------------

const NFS: u32 = 100_003;
const MOUNT: u32 = 100_005;
const OK: u32 = 0;
const NOENT: u32 = 2;
const DIRECTORY: u32 = 2;

struct Client {
    stream: TcpStream,
    xid: u32,
    cred: Vec<u8>,
    root: Vec<u8>,
}

fn finish(w: &mut XdrWriter) -> Vec<u8> {
    std::mem::take(w).finish().unwrap()
}

/// Reads `post_op_attr`; the file type and size.
fn post_op(r: &mut XdrReader<'_>) -> Option<(u32, u64)> {
    r.bool().unwrap().then(|| {
        let ftype = r.u32().unwrap();
        r.fixed_opaque(16).unwrap();
        let size = r.u64().unwrap();
        r.fixed_opaque(56).unwrap();
        (ftype, size)
    })
}

impl Client {
    /// Connects as uid 1000 and mounts the export.
    fn connect(to: SocketAddr) -> Self {
        let stream = TcpStream::connect(to).expect("connect");
        stream.set_read_timeout(Some(SOON)).unwrap();
        stream.set_nodelay(true).unwrap();
        let mut c = Self {
            stream,
            xid: 1,
            cred: encode_auth_sys(1, b"client", 1000, 1000, &[]),
            root: Vec::new(),
        };
        let mut w = XdrWriter::new();
        w.string(b"/tank");
        let (st, rest) = c.call(MOUNT, 1, &finish(&mut w));
        assert_eq!(st, OK, "MNT");
        c.root = XdrReader::new(&rest).opaque(64).unwrap().to_vec();
        c
    }

    /// The status of a `SUCCESS` reply, and what follows it.
    fn call(&mut self, program: u32, procedure: u32, args: &[u8]) -> (u32, Vec<u8>) {
        self.xid += 1;
        let record = encode_call(self.xid, program, 3, procedure, (1, &self.cred), args);
        self.stream.write_all(&frame(&record).unwrap()).unwrap();
        let mut mark = [0u8; 4];
        self.stream.read_exact(&mut mark).expect("reply");
        let mark = u32::from_be_bytes(mark);
        assert!(mark >> 31 == 1, "a reply in one fragment");
        let mut body = vec![0u8; usize::try_from(mark & 0x7fff_ffff).unwrap()];
        self.stream.read_exact(&mut body).expect("reply body");
        let mut r = XdrReader::new(&body);
        assert_eq!(r.u32().unwrap(), self.xid);
        // REPLY, accepted, empty verifier, SUCCESS.
        let head: Vec<u32> = (0..5).map(|_| r.u32().unwrap()).collect();
        assert_eq!(head, [1, 0, 0, 0, 0]);
        (r.u32().unwrap(), r.rest().to_vec())
    }

    fn lookup(&mut self, dir: &[u8], name: &str) -> Option<Vec<u8>> {
        let mut w = XdrWriter::new();
        w.opaque(dir).string(name.as_bytes());
        let (st, rest) = self.call(NFS, 3, &finish(&mut w));
        assert!(st == OK || st == NOENT, "LOOKUP {name}: {st}");
        (st == OK).then(|| XdrReader::new(&rest).opaque(64).unwrap().to_vec())
    }

    /// The handle of `path` ("" is the root).
    fn find(&mut self, path: &str) -> Option<Vec<u8>> {
        let mut at = self.root.clone();
        for part in path.split('/').filter(|p| !p.is_empty()) {
            at = self.lookup(&at, part)?;
        }
        Some(at)
    }

    /// The handle of the directory of `path`, and its last component.
    fn parent<'a>(&mut self, path: &'a str) -> (Vec<u8>, &'a str) {
        let (dir, name) = path.rsplit_once('/').unwrap_or(("", path));
        (self.find(dir).expect(dir), name)
    }

    /// CREATE (guarded) or MKDIR.
    fn make(&mut self, path: &str, dir: bool) -> (u32, Vec<u8>) {
        let (parent, name) = self.parent(path);
        let mut w = XdrWriter::new();
        w.opaque(&parent).string(name.as_bytes());
        if !dir {
            w.u32(1);
        }
        w.bool(true).u32(if dir { 0o755 } else { 0o644 });
        w.bool(false).bool(false).bool(false).u32(0).u32(0);
        let (st, rest) = self.call(NFS, if dir { 9 } else { 8 }, &finish(&mut w));
        if st != OK {
            return (st, Vec::new());
        }
        let mut r = XdrReader::new(&rest);
        assert!(r.bool().unwrap(), "the reply carries the handle");
        (st, r.opaque(64).unwrap().to_vec())
    }

    fn mkdir(&mut self, path: &str) {
        assert_eq!(self.make(path, true).0, OK, "MKDIR {path}");
    }

    fn create(&mut self, path: &str) -> Vec<u8> {
        let (st, fh) = self.make(path, false);
        assert_eq!(st, OK, "CREATE {path}");
        fh
    }

    /// One WRITE of at most 1 MiB; returns the status.
    fn try_write(&mut self, fh: &[u8], offset: u64, data: &[u8], stable: bool) -> u32 {
        let len = u32::try_from(data.len()).unwrap();
        let mut w = XdrWriter::new();
        w.opaque(fh).u64(offset).u32(len);
        w.u32(if stable { 2 } else { 0 }).opaque(data);
        let (st, rest) = self.call(NFS, 7, &finish(&mut w));
        if st == OK {
            let mut r = XdrReader::new(&rest);
            if r.bool().unwrap() {
                r.fixed_opaque(24).unwrap();
            }
            post_op(&mut r);
            assert_eq!(r.u32().unwrap(), len, "a short write");
        }
        st
    }

    /// WRITE; `stable` is `FILE_SYNC`, otherwise `UNSTABLE`.
    fn write(&mut self, fh: &[u8], mut offset: u64, data: &[u8], stable: bool) {
        for part in data.chunks(MIB) {
            assert_eq!(
                self.try_write(fh, offset, part, stable),
                OK,
                "WRITE at {offset}"
            );
            offset += part.len() as u64;
        }
    }

    fn commit(&mut self, fh: &[u8]) {
        let mut w = XdrWriter::new();
        w.opaque(fh).u64(0).u32(0);
        assert_eq!(self.call(NFS, 21, &finish(&mut w)).0, OK, "COMMIT");
    }

    fn truncate(&mut self, path: &str, size: u64) {
        let fh = self.find(path).expect(path);
        let mut w = XdrWriter::new();
        w.opaque(&fh).bool(false).bool(false).bool(false);
        w.bool(true).u64(size).u32(0).u32(0).bool(false);
        assert_eq!(self.call(NFS, 2, &finish(&mut w)).0, OK, "SETATTR {path}");
    }

    fn remove(&mut self, path: &str) {
        let (dir, name) = self.parent(path);
        let mut w = XdrWriter::new();
        w.opaque(&dir).string(name.as_bytes());
        assert_eq!(self.call(NFS, 12, &finish(&mut w)).0, OK, "REMOVE {path}");
    }

    fn rename(&mut self, from: &str, to: &str) {
        let ((d1, n1), (d2, n2)) = (self.parent(from), self.parent(to));
        let mut w = XdrWriter::new();
        w.opaque(&d1).string(n1.as_bytes());
        w.opaque(&d2).string(n2.as_bytes());
        assert_eq!(self.call(NFS, 14, &finish(&mut w)).0, OK, "RENAME {from}");
    }

    fn read_all(&mut self, fh: &[u8]) -> Vec<u8> {
        let mut out = Vec::new();
        loop {
            let mut w = XdrWriter::new();
            w.opaque(fh)
                .u64(out.len() as u64)
                .u32(u32::try_from(MIB).unwrap());
            let (st, rest) = self.call(NFS, 6, &finish(&mut w));
            assert_eq!(st, OK, "READ at {}", out.len());
            let mut r = XdrReader::new(&rest);
            post_op(&mut r);
            r.u32().unwrap();
            let eof = r.bool().unwrap();
            let data = r.opaque(2 * MIB).unwrap();
            out.extend_from_slice(data);
            if eof {
                return out;
            }
            assert!(!data.is_empty(), "READ made no progress");
        }
    }

    /// Names, handles, types and sizes of a directory's entries (READDIRPLUS).
    fn list(&mut self, dir: &[u8]) -> Vec<(String, Vec<u8>, u32, u64)> {
        let (mut out, mut cookie, mut verf) = (Vec::new(), 0u64, [0u8; 8]);
        loop {
            let mut w = XdrWriter::new();
            w.opaque(dir).u64(cookie).fixed_opaque(&verf);
            w.u32(4096).u32(32 * 1024);
            let (st, rest) = self.call(NFS, 17, &finish(&mut w));
            assert_eq!(st, OK, "READDIRPLUS");
            let mut r = XdrReader::new(&rest);
            post_op(&mut r);
            verf.copy_from_slice(r.fixed_opaque(8).unwrap());
            while r.bool().unwrap() {
                r.u64().unwrap();
                let name = String::from_utf8(r.string(255).unwrap().to_vec()).unwrap();
                cookie = r.u64().unwrap();
                let (ftype, size) = post_op(&mut r).expect("attributes");
                assert!(r.bool().unwrap(), "a handle");
                let fh = r.opaque(64).unwrap().to_vec();
                if name != "." && name != ".." {
                    out.push((name, fh, ftype, size));
                }
            }
            if r.bool().unwrap() {
                return out;
            }
        }
    }
}

// ---- the files a test expects ---------------------------------------------------------------

/// Path to content; `None` is a directory.
type Tree = BTreeMap<String, Option<Vec<u8>>>;

/// `len` bytes that do not compress, with [`DATA_MARK`] every 64 KiB.
fn noise(seed: u64, len: usize) -> Vec<u8> {
    let mut x = seed.wrapping_mul(0x9e37_79b9_7f4a_7c15) | 1;
    let mut out = Vec::with_capacity(len + 8);
    while out.len() < len {
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        out.extend_from_slice(&x.to_le_bytes());
    }
    out.truncate(len);
    for block in out.chunks_mut(64 << 10) {
        if let Some(head) = block.get_mut(..DATA_MARK.len()) {
            head.copy_from_slice(DATA_MARK.as_bytes());
        }
    }
    out
}

/// Creates directories, sub-directories and files, overwrites part of one, truncates one, renames
/// two and removes one. Everything is stable when it returns.
fn work(c: &mut Client, tree: &mut Tree, round: u64) {
    let top = format!("{NAME_MARK}-dir{round}");
    let sub = format!("{top}/{NAME_MARK}-sub");
    for dir in [top.clone(), sub.clone()] {
        c.mkdir(&dir);
        tree.insert(dir, None);
    }

    let mut big = noise(round, 5 * MIB + 12_345);
    let path = format!("{sub}/{NAME_MARK}-big");
    let fh = c.create(&path);
    c.write(&fh, 0, &big, false);
    c.commit(&fh);
    let patch = noise(round + 100, 300_000);
    big[1_500_001..1_800_001].copy_from_slice(&patch);
    c.write(&fh, 1_500_001, &patch, false);
    c.commit(&fh);
    tree.insert(path, Some(big));

    for i in 0..12u64 {
        let data = format!("{DATA_MARK} round {round} file {i}\n").repeat(1 + 40 * i as usize);
        let path = format!("{top}/{NAME_MARK}-small{i}");
        let fh = c.create(&path);
        c.write(&fh, 0, data.as_bytes(), true);
        tree.insert(path, Some(data.into_bytes()));
    }

    let path = format!("{top}/{NAME_MARK}-cut");
    let mut cut = noise(round + 200, 700_000);
    let fh = c.create(&path);
    c.write(&fh, 0, &cut, true);
    c.truncate(&path, 123_457);
    cut.truncate(123_457);
    tree.insert(path, Some(cut));

    for (from, to) in [
        (
            format!("{top}/{NAME_MARK}-small1"),
            format!("{sub}/{NAME_MARK}-moved"),
        ),
        (
            format!("{top}/{NAME_MARK}-small2"),
            format!("{top}/{NAME_MARK}-small3"),
        ),
    ] {
        c.rename(&from, &to);
        let data = tree.remove(&from).unwrap();
        tree.insert(to, data);
    }
    let path = format!("{top}/{NAME_MARK}-small4");
    c.remove(&path);
    tree.remove(&path);
}

/// Less of the same, for tests about something else.
fn small_work(c: &mut Client, tree: &mut Tree) {
    let dir = format!("{NAME_MARK}-dir");
    c.mkdir(&dir);
    let path = format!("{dir}/{NAME_MARK}-file");
    let data = noise(7, 200_000);
    let fh = c.create(&path);
    c.write(&fh, 0, &data, true);
    tree.insert(dir, None);
    tree.insert(path, Some(data));
}

/// The server holds exactly `tree`: no name more, no name less, every byte equal.
fn verify(c: &mut Client, tree: &Tree) {
    let mut found = Tree::new();
    let mut todo = vec![(String::new(), c.root.clone())];
    while let Some((dir, fh)) = todo.pop() {
        for (name, fh, ftype, size) in c.list(&fh) {
            let path = format!("{dir}{name}");
            if ftype == DIRECTORY {
                todo.push((format!("{path}/"), fh));
                found.insert(path, None);
            } else {
                let data = c.read_all(&fh);
                assert_eq!(data.len() as u64, size, "{path}: size");
                found.insert(path, Some(data));
            }
        }
    }
    let names = |t: &Tree| t.keys().cloned().collect::<Vec<_>>();
    assert_eq!(names(&found), names(tree), "the names differ");
    for (path, want) in tree {
        assert!(&found[path] == want, "{path}: the content differs");
    }
}

// ---- the server process ---------------------------------------------------------------------

/// A temporary directory with one dataset's directories, its configuration and its secrets.
struct Lab {
    dir: tempfile::TempDir,
    /// None of these may appear in what a server prints.
    secrets: Mutex<Vec<String>>,
}

impl Lab {
    fn new() -> Self {
        Self {
            // Whatever the umask: secrets in a directory that the group can write to are refused.
            dir: tempfile::Builder::new()
                .permissions(PermissionsExt::from_mode(0o700))
                .tempdir()
                .unwrap(),
            secrets: Mutex::default(),
        }
    }

    fn path(&self, name: &str) -> PathBuf {
        self.dir.path().join(name)
    }

    /// Writes a file with mode 0600 whose content (or `secret`, a part of it) must stay secret.
    fn secret_file(&self, name: &str, content: &str, secret: &str) {
        let mut f = std::fs::File::options()
            .write(true)
            .create(true)
            .truncate(true)
            .mode(0o600)
            .open(self.path(name))
            .unwrap();
        f.write_all(content.as_bytes()).unwrap();
        lock(&self.secrets).push(secret.to_owned());
    }

    /// Runs `keygen` and registers the key as a secret.
    fn keygen(&self, name: &str) {
        let out = self.run(&["keygen", "--out", self.path(name).to_str().unwrap()]);
        assert_eq!(out.0, Some(0), "{}", out.1);
        let key = std::fs::read_to_string(self.path(name)).unwrap();
        assert_eq!(key.trim_end().len(), 64);
        assert!(!out.1.contains(key.trim_end()), "keygen printed the key");
        let mode = self.path(name).metadata().unwrap().permissions().mode();
        assert_eq!(mode & 0o777, 0o600);
        lock(&self.secrets).push(key.trim_end().to_owned());
    }

    /// Runs a command that ends by itself; its exit code and all output.
    fn run(&self, args: &[&str]) -> (Option<i32>, String) {
        let out = command(args).output().unwrap();
        let text = String::from_utf8_lossy(&[out.stdout, out.stderr].concat()).into_owned();
        self.check_output(&text);
        (out.status.code(), text)
    }

    /// Runs `nerofs` against the admin socket `admin.sock`, with nobody to ask.
    fn nerofs(&self, line: &str) -> (Option<i32>, String) {
        let out = Command::new(env!("CARGO_BIN_EXE_nerofs"))
            .args(line.split_whitespace())
            .arg("--socket")
            .arg(self.path("admin.sock"))
            .env("TZ", "UTC")
            .stdin(Stdio::null())
            .output()
            .unwrap();
        let text = String::from_utf8([out.stdout, out.stderr].concat()).unwrap();
        self.check_output(&text);
        (out.status.code(), text)
    }

    fn check_output(&self, text: &str) {
        let lower = text.to_ascii_lowercase();
        for s in lock(&self.secrets).iter() {
            assert!(
                !lower.contains(&s.to_ascii_lowercase()),
                "a secret was printed (it starts with {:?})",
                &s[..4]
            );
        }
    }

    /// Writes a configuration that serves one dataset, whose directories are `{tag}j`, `{tag}m`
    /// and `{tag}d`. In `dataset` and `tables`, `@` stands for the temporary directory.
    fn config(&self, tag: &str, dataset: &str, tables: &str) -> PathBuf {
        let text = format!(
            "config_version = 2\n[log]\nlevel = \"debug\"\n\
             [[zone]]\nname = \"lan\"\ntrusted = true\ncidrs = [\"127.0.0.0/8\"]\n\
             [[dataset]]\nname = \"tank\"\nroot_mode = \"0777\"\n\
             journal_dir = \"@/{tag}j\"\nmetadata_dir = \"@/{tag}m\"\ndata_dir = \"@/{tag}d\"\n\
             {dataset}\n\
             [[export]]\nname = \"tank\"\ndataset = \"tank\"\nzones = [\"lan\"]\nrequire_reserved_port = false\n\
             [[listener]]\nname = \"nfs\"\nprotocol = \"nfs\"\naddress = \"127.0.0.1\"\nport = 0\nzones = [\"lan\"]\n\
             {tables}\n"
        )
        .replace('@', self.dir.path().to_str().unwrap());
        static N: AtomicUsize = AtomicUsize::new(0);
        let path = self.path(&format!("c{}.toml", N.fetch_add(1, Ordering::Relaxed)));
        std::fs::write(&path, text).unwrap();
        path
    }

    fn start(&self, config: &Path) -> Serving<'_> {
        let mut s = self.spawn(config);
        s.wait_for("nerofs-server ready");
        s
    }

    fn spawn(&self, config: &Path) -> Serving<'_> {
        self.spawn_with(config, |_| {})
    }

    fn spawn_with(&self, config: &Path, change: impl FnOnce(&mut Command)) -> Serving<'_> {
        let mut serve = command(&["serve", "--config", config.to_str().unwrap()]);
        change(&mut serve);
        let mut child = serve
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        let log = Arc::new(Mutex::new(Vec::new()));
        let outputs: [Box<dyn Read + Send>; 2] = [
            Box::new(child.stdout.take().unwrap()),
            Box::new(child.stderr.take().unwrap()),
        ];
        let readers = outputs
            .into_iter()
            .map(|out| {
                let log = Arc::clone(&log);
                std::thread::spawn(move || {
                    for line in BufReader::new(out).split(b'\n').map_while(Result::ok) {
                        lock(&log).push(String::from_utf8_lossy(&line).into_owned());
                    }
                })
            })
            .collect();
        Serving {
            lab: self,
            child,
            log,
            readers,
            seen: 0,
        }
    }

    /// The server refuses to start with `config`: exit code 1 and a message with `needle`.
    fn refused(&self, config: &Path, needle: &str) {
        let mut s = self.spawn(config);
        let code = s.wait_exit();
        let text = s.output();
        assert_eq!(code, Some(1), "wanted `{needle}`:\n{text}");
        assert!(!text.contains("listening"), "{text}");
        let error = text.lines().find(|l| l.contains(needle));
        let error = error.unwrap_or_else(|| panic!("no `{needle}` in:\n{text}"));
        eprintln!("refused: {error}");
    }

    /// Files of the dataset `tag` that contain `needle`.
    fn files_with(&self, tag: &str, needle: &str) -> Vec<PathBuf> {
        let has = |b: &[u8]| b.windows(needle.len()).any(|w| w == needle.as_bytes());
        self.dataset_files(tag)
            .into_iter()
            .filter(|(path, data)| has(data) || path.to_string_lossy().contains(needle))
            .map(|(path, _)| path)
            .collect()
    }

    /// Every file under the three directories of the dataset `tag`.
    fn dataset_files(&self, tag: &str) -> BTreeMap<PathBuf, Vec<u8>> {
        let mut out = BTreeMap::new();
        let mut todo: Vec<PathBuf> = ["j", "m", "d"]
            .iter()
            .map(|d| self.path(&format!("{tag}{d}")))
            .collect();
        while let Some(dir) = todo.pop() {
            for e in std::fs::read_dir(&dir).unwrap() {
                let path = e.unwrap().path();
                if path.is_dir() {
                    todo.push(path);
                } else {
                    let data = std::fs::read(&path).unwrap();
                    out.insert(path, data);
                }
            }
        }
        out
    }
}

/// The server binary without the proxy settings of the machine.
fn command(args: &[&str]) -> Command {
    let mut c = Command::new(env!("CARGO_BIN_EXE_nerofs-server"));
    c.args(args).stdin(Stdio::null());
    for name in ["http_proxy", "https_proxy", "all_proxy"] {
        c.env_remove(name).env_remove(name.to_ascii_uppercase());
    }
    c
}

struct Serving<'a> {
    lab: &'a Lab,
    child: Child,
    log: Arc<Mutex<Vec<String>>>,
    readers: Vec<JoinHandle<()>>,
    /// Lines that `wait_for` went past.
    seen: usize,
}

impl Serving<'_> {
    /// Waits for a new line with `needle`.
    fn wait_for(&mut self, needle: &str) -> String {
        let deadline = Instant::now() + SOON;
        loop {
            // Looked at before the log, so that the last lines of a dead server are still read.
            let ended = self.readers.iter().all(JoinHandle::is_finished);
            {
                let log = lock(&self.log);
                while let Some(line) = log.get(self.seen) {
                    self.seen += 1;
                    if line.contains(needle) {
                        return line.clone();
                    }
                }
            }
            assert!(
                !ended && Instant::now() < deadline,
                "`{needle}` not seen in:\n{}",
                self.output()
            );
            std::thread::sleep(Duration::from_millis(10));
        }
    }

    fn output(&self) -> String {
        lock(&self.log).join("\n")
    }

    fn client(&self) -> Client {
        let log = self.output();
        let addr = log
            .lines()
            .filter(|l| l.contains("listening"))
            .find_map(|l| l.split("address=").nth(1)?.split(' ').next()?.parse().ok())
            .unwrap_or_else(|| panic!("no address in:\n{log}"));
        Client::connect(addr)
    }

    fn wait_exit(&mut self) -> Option<i32> {
        let deadline = Instant::now() + SOON;
        let status = loop {
            if let Some(status) = self.child.try_wait().unwrap() {
                break status;
            }
            assert!(
                Instant::now() < deadline,
                "the server did not exit:\n{}",
                self.output()
            );
            std::thread::sleep(Duration::from_millis(10));
        };
        for r in self.readers.drain(..) {
            r.join().unwrap();
        }
        status.code()
    }

    /// SIGTERM, and a clean end.
    fn term(mut self) {
        let pid = rustix::process::Pid::from_child(&self.child);
        rustix::process::kill_process(pid, rustix::process::Signal::TERM).unwrap();
        let code = self.wait_exit();
        let text = self.output();
        assert_eq!(code, Some(0), "{text}");
        assert!(text.contains("nerofs-server stopped"), "{text}");
    }

    /// SIGKILL.
    fn kill(mut self) {
        self.child.kill().unwrap();
        assert_eq!(self.wait_exit(), None);
    }
}

impl Drop for Serving<'_> {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
        for r in self.readers.drain(..) {
            let _ = r.join();
        }
        if std::thread::panicking() {
            eprintln!("--- server output\n{}", self.output());
        } else {
            self.lab.check_output(&self.output());
        }
    }
}

// ---- small HTTP server ----------------------------------------------------------------------

struct Request {
    method: String,
    path: String,
    query: BTreeMap<String, String>,
    headers: BTreeMap<String, String>,
    body: Vec<u8>,
}

struct Response {
    status: u16,
    headers: Vec<(&'static str, String)>,
    body: Vec<u8>,
}

fn answer(status: u16, body: impl Into<Vec<u8>>) -> Response {
    Response {
        status,
        headers: Vec::new(),
        body: body.into(),
    }
}

fn percent_decode(s: &str) -> String {
    let (b, mut out, mut i) = (s.as_bytes(), Vec::new(), 0);
    while i < b.len() {
        if b[i] == b'%' {
            out.push(u8::from_str_radix(&s[i + 1..i + 3], 16).unwrap());
            i += 3;
        } else {
            out.push(b[i]);
            i += 1;
        }
    }
    String::from_utf8(out).unwrap()
}

/// An HTTP/1.1 server on its own thread, one request per connection. Dropping it closes the port.
struct Http {
    addr: SocketAddr,
    stop: Arc<AtomicBool>,
    thread: Option<JoinHandle<()>>,
}

impl Http {
    fn start(
        addr: SocketAddr,
        handler: impl Fn(&Request) -> Response + Send + Sync + 'static,
    ) -> Self {
        let listener = TcpListener::bind(addr).unwrap();
        let addr = listener.local_addr().unwrap();
        let stop = Arc::new(AtomicBool::new(false));
        let (stopping, handler) = (Arc::clone(&stop), Arc::new(handler));
        let thread = std::thread::spawn(move || {
            for stream in listener.incoming() {
                if stopping.load(Ordering::Acquire) {
                    return;
                }
                let (stream, handler) = (stream.unwrap(), Arc::clone(&handler));
                // A client may give up in the middle; that only ends its connection.
                std::thread::spawn(move || drop(Self::serve(stream, &*handler)));
            }
        });
        Self {
            addr,
            stop,
            thread: Some(thread),
        }
    }

    fn serve(stream: TcpStream, handler: &dyn Fn(&Request) -> Response) -> std::io::Result<()> {
        stream.set_read_timeout(Some(SOON))?;
        let mut input = BufReader::new(stream);
        let mut line = String::new();
        input.read_line(&mut line)?;
        let mut words = line.split_whitespace();
        let (Some(method), Some(target)) = (words.next(), words.next()) else {
            return Ok(());
        };
        let (path, query) = target.split_once('?').unwrap_or((target, ""));
        let mut req = Request {
            method: method.to_owned(),
            path: percent_decode(path),
            query: query
                .split('&')
                .map(|kv| kv.split_once('=').unwrap_or((kv, "")))
                .map(|(k, v)| (percent_decode(k), percent_decode(v)))
                .collect(),
            headers: BTreeMap::new(),
            body: Vec::new(),
        };
        loop {
            let mut line = String::new();
            input.read_line(&mut line)?;
            let Some((name, value)) = line.split_once(':') else {
                break;
            };
            req.headers
                .insert(name.to_ascii_lowercase(), value.trim().to_owned());
        }
        if let Some(len) = req.headers.get("content-length") {
            req.body = vec![0; len.parse().unwrap()];
            input.read_exact(&mut req.body)?;
        }
        let res = handler(&req);
        let mut head = format!("HTTP/1.1 {} X\r\nConnection: close\r\n", res.status);
        for (name, value) in &res.headers {
            head += &format!("{name}: {value}\r\n");
        }
        if !res.headers.iter().any(|(n, _)| *n == "Content-Length") && res.status != 204 {
            head += &format!("Content-Length: {}\r\n", res.body.len());
        }
        let mut stream = input.into_inner();
        stream.write_all(head.as_bytes())?;
        stream.write_all(b"\r\n")?;
        stream.write_all(&res.body)
    }
}

impl Drop for Http {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Release);
        let _ = TcpStream::connect(self.addr);
        if let Some(t) = self.thread.take() {
            let _ = t.join();
        }
    }
}

// ---- S3 stand-in ----------------------------------------------------------------------------

const S3_SECRET: &str = "s3SecretKeyThatMustStayHidden0123456789x";
/// As small as can be, so that every listing of more objects needs a continuation token.
const S3_PAGE: usize = 1;

#[derive(Default)]
struct Bucket {
    /// Key (with the bucket name in front) to content.
    objects: Mutex<BTreeMap<String, Vec<u8>>>,
    /// Refuses everything with 503 while set.
    down: AtomicBool,
    refused: AtomicUsize,
    /// `METHOD status`, or `next page` of a listing, to how often it was answered.
    answers: Mutex<BTreeMap<String, usize>>,
}

struct S3 {
    bucket: Arc<Bucket>,
    http: Http,
}

fn etag(data: &[u8]) -> String {
    let hash = data.iter().fold(0xcbf2_9ce4_8422_2325u64, |h, b| {
        (h ^ u64::from(*b)).wrapping_mul(0x0100_0000_01b3)
    });
    format!("\"{hash:016x}\"")
}

impl Bucket {
    fn handle(&self, req: &Request) -> Response {
        if self.down.load(Ordering::Acquire) {
            self.refused.fetch_add(1, Ordering::AcqRel);
            return answer(503, "<Error><Code>ServiceUnavailable</Code></Error>");
        }
        let res = self.answer(req);
        let what = match req.query.contains_key("continuation-token") {
            true => "next page".to_owned(),
            false => format!("{} {}", req.method, res.status),
        };
        *lock(&self.answers).entry(what).or_default() += 1;
        res
    }

    fn answer(&self, req: &Request) -> Response {
        let signed = req
            .headers
            .get("authorization")
            .is_some_and(|a| a.starts_with("AWS4-HMAC-SHA256 Credential=LABKEYID/"));
        if !signed {
            return answer(403, "<Error><Code>AccessDenied</Code></Error>");
        }
        let key = req.path.trim_start_matches('/').to_owned();
        let mut objects = lock(&self.objects);
        match req.method.as_str() {
            "PUT" => {
                if req.headers.get("if-none-match").is_some_and(|v| v == "*")
                    && objects.contains_key(&key)
                {
                    return answer(412, "<Error><Code>PreconditionFailed</Code></Error>");
                }
                let mut res = answer(200, "");
                res.headers.push(("ETag", etag(&req.body)));
                objects.insert(key, req.body.clone());
                res
            }
            "GET" if req.query.get("list-type").is_some_and(|v| v == "2") => {
                Self::list(&objects, key.trim_end_matches('/'), &req.query)
            }
            "GET" | "HEAD" => {
                let Some(data) = objects.get(&key) else {
                    return answer(404, "<Error><Code>NoSuchKey</Code></Error>");
                };
                let range = req.headers.get("range").map(|r| {
                    let (a, b) = r.strip_prefix("bytes=").unwrap().split_once('-').unwrap();
                    let end = b.parse().map_or(data.len(), |b: usize| b + 1);
                    a.parse().unwrap()..end.min(data.len())
                });
                let mut res = match range {
                    Some(r) if r.start >= data.len() => return answer(416, ""),
                    Some(r) => {
                        let mut res = answer(206, &data[r.clone()]);
                        let shown = format!("bytes {}-{}/{}", r.start, r.end - 1, data.len());
                        res.headers.push(("Content-Range", shown));
                        res
                    }
                    None => answer(200, data.clone()),
                };
                res.headers.push(("ETag", etag(data)));
                res.headers
                    .push(("Last-Modified", "Thu, 01 Jan 2026 00:00:00 GMT".to_owned()));
                if req.method == "HEAD" {
                    res.headers.push(("Content-Length", data.len().to_string()));
                    res.body.clear();
                }
                res
            }
            "DELETE" => {
                objects.remove(&key);
                answer(204, "")
            }
            // DeleteObjects.
            "POST" if req.query.contains_key("delete") => {
                let text = std::str::from_utf8(&req.body).unwrap();
                let mut xml = "<DeleteResult>".to_owned();
                for part in text.split("<Key>").skip(1) {
                    let name = part.split("</Key>").next().unwrap();
                    objects.remove(&format!("{}/{name}", key.trim_end_matches('/')));
                    xml += &format!("<Deleted><Key>{name}</Key></Deleted>");
                }
                answer(200, xml + "</DeleteResult>")
            }
            _ => answer(405, ""),
        }
    }

    /// `ListObjectsV2`, in key order.
    fn list(
        objects: &BTreeMap<String, Vec<u8>>,
        bucket: &str,
        query: &BTreeMap<String, String>,
    ) -> Response {
        let get = |name: &str| query.get(name).cloned().unwrap_or_default();
        let after = get("start-after").max(get("continuation-token"));
        let max = get("max-keys").parse().unwrap_or(1000).min(S3_PAGE);
        let found: Vec<(&str, &Vec<u8>)> = objects
            .iter()
            .filter_map(|(k, v)| Some((k.strip_prefix(bucket)?.strip_prefix('/')?, v)))
            .filter(|(k, _)| k.starts_with(&get("prefix")) && *k > after.as_str())
            .collect();
        let more = found.len() > max;
        let mut xml = format!(
            "<?xml version=\"1.0\" encoding=\"UTF-8\"?><ListBucketResult><IsTruncated>{more}</IsTruncated>"
        );
        for (k, v) in found.iter().take(max) {
            xml += &format!(
                "<Contents><Key>{k}</Key><LastModified>2026-01-01T00:00:00.000Z</LastModified><ETag>{}</ETag><Size>{}</Size></Contents>",
                etag(v).replace('"', "&quot;"),
                v.len()
            );
        }
        if more {
            let last = found[max - 1].0;
            xml += &format!("<NextContinuationToken>{last}</NextContinuationToken>");
        }
        answer(200, xml + "</ListBucketResult>")
    }

    fn set_down(&self, down: bool) {
        self.down.store(down, Ordering::Release);
    }

    fn count(&self) -> usize {
        lock(&self.objects).len()
    }

    fn bytes(&self) -> usize {
        lock(&self.objects).values().map(Vec::len).sum()
    }
}

impl S3 {
    fn start() -> Self {
        let bucket = Arc::new(Bucket::default());
        let theirs = Arc::clone(&bucket);
        Self {
            http: Http::start("127.0.0.1:0".parse().unwrap(), move |r| theirs.handle(r)),
            bucket,
        }
    }

    /// The `[[s3]]` table, and its credentials file.
    fn table(&self, lab: &Lab, bucket: &str) -> String {
        lab.secret_file(
            "s3.cred",
            &format!("# lab\naccess_key_id = LABKEYID\nsecret_access_key = {S3_SECRET}\n"),
            S3_SECRET,
        );
        format!(
            "[[s3]]\nname = \"far\"\nendpoint = \"http://{}\"\nbucket = \"{bucket}\"\nprefix = \"lab\"\n\
             credentials_file = \"@/s3.cred\"\nallow_insecure_http_lab = true\nrequest_timeout_secs = 2\n",
            self.http.addr
        )
    }
}

// ---- OpenBao stand-in -----------------------------------------------------------------------

const BAO_TOKEN: &str = "s.OpenBaoTokenThatMustStayHidden";

/// The transit endpoints the key holder uses. "Encryption" is an XOR with a pad made from the key
/// name and the context, plus a checksum, so that a wrong key or context is noticed.
#[derive(Default)]
struct Transit {
    /// Key name to whether it may be deleted.
    keys: Mutex<BTreeMap<String, bool>>,
    decrypted: AtomicUsize,
}

fn json_field(body: &[u8], name: &str) -> String {
    let text = std::str::from_utf8(body).unwrap();
    let start = format!("\"{name}\":\"");
    let rest = text.split_once(&start).expect("the field").1;
    rest.split('"').next().unwrap().to_owned()
}

impl Transit {
    fn pad(name: &str, context: &str, data: &[u8]) -> Vec<u8> {
        let pad = format!("{name}|{context}|");
        data.iter()
            .zip(pad.bytes().cycle())
            .map(|(a, b)| a ^ b ^ 0xa5)
            .collect()
    }

    fn handle(&self, req: &Request) -> Response {
        if req.headers.get("x-vault-token").map(String::as_str) != Some(BAO_TOKEN) {
            return answer(403, "{\"errors\":[\"permission denied\"]}");
        }
        let Some(rest) = req.path.strip_prefix("/v1/lab-transit/") else {
            return answer(404, "{}");
        };
        let mut keys = lock(&self.keys);
        let parts: Vec<&str> = rest.split('/').collect();
        match (req.method.as_str(), parts.as_slice()) {
            ("GET", ["keys", name]) => match keys.contains_key(*name) {
                true => answer(200, "{\"data\":{}}"),
                false => answer(404, "{\"errors\":[]}"),
            },
            ("POST", ["keys", name]) => {
                keys.insert((*name).to_owned(), false);
                answer(204, "")
            }
            ("POST", ["keys", name, "config"]) => {
                keys.insert((*name).to_owned(), true);
                answer(204, "")
            }
            ("DELETE", ["keys", name]) => match keys.get(*name) {
                Some(true) => {
                    keys.remove(*name);
                    answer(204, "")
                }
                Some(false) => answer(400, "{}"),
                None => answer(404, "{}"),
            },
            ("POST", [op @ ("encrypt" | "decrypt"), name]) => {
                if !keys.contains_key(*name) {
                    return answer(404, "{}");
                }
                let context = json_field(&req.body, "context");
                if *op == "encrypt" {
                    let mut plain = base64_decode(&json_field(&req.body, "plaintext")).unwrap();
                    plain.extend(etag(&plain).into_bytes());
                    let sealed = base64_encode(&Self::pad(name, &context, &plain));
                    let body = format!("{{\"data\":{{\"ciphertext\":\"vault:v1:{sealed}\"}}}}");
                    return answer(200, body);
                }
                let sealed = json_field(&req.body, "ciphertext");
                let sealed = base64_decode(sealed.strip_prefix("vault:v1:").unwrap()).unwrap();
                let plain = Self::pad(name, &context, &sealed);
                match plain.split_at_checked(plain.len().saturating_sub(18)) {
                    Some((data, sum)) if etag(data).as_bytes() == sum => {
                        self.decrypted.fetch_add(1, Ordering::AcqRel);
                        let data = base64_encode(data);
                        answer(200, format!("{{\"data\":{{\"plaintext\":\"{data}\"}}}}"))
                    }
                    _ => answer(400, "{}"),
                }
            }
            _ => answer(405, "{}"),
        }
    }
}

// ---- configurations -------------------------------------------------------------------------

/// Garbage collection is off here; the tests about it switch it on.
const OBJECT: &str = "mode = \"object\"\nlocal_capacity_gib = 1\n";
const PLAIN: &str = "encryption = false\n";
const SEALED: &str = "key_holder = \"disk\"\n";
const NO_GC: &str = "gc_interval_secs = 0\n";
const ADMIN: &str = "[admin]\nsocket = \"@/admin.sock\"\n";
const DISK: &str = "[[key_holder]]\nname = \"disk\"\nkind = \"local-file\"\ndir = \"@/holder\"\nkek_file = \"@/kek\"\n";

/// Data written before SIGTERM and data written right before SIGKILL are both there afterwards.
/// `look` sees the files the killed server left, with the last writes still in the journal.
fn survives_restarts(lab: &Lab, config: &Path, look: impl Fn()) {
    let mut tree = Tree::new();
    let s = lab.start(config);
    let mut c = s.client();
    work(&mut c, &mut tree, 1);
    verify(&mut c, &tree);
    s.term();

    let s = lab.start(config);
    let mut c = s.client();
    verify(&mut c, &tree);
    work(&mut c, &mut tree, 2);
    s.kill();
    look();

    let s = lab.start(config);
    verify(&mut s.client(), &tree);
    s.term();
}

fn assert_no_plaintext(lab: &Lab) {
    for mark in [NAME_MARK, DATA_MARK] {
        let found = lab.files_with("", mark);
        assert!(found.is_empty(), "{mark} is readable in {found:?}");
    }
}

// ---- tests ----------------------------------------------------------------------------------

#[test]
fn native_data_survives_restarts_and_the_dataset_is_not_marked() {
    let lab = Lab::new();
    let config = lab.config("", "", "");
    survives_restarts(&lab, &config, || ());
    assert!(!lab.path("m/data-plane").exists());
    assert!(!lab.path("m/keystore").exists());
}

#[test]
fn object_data_without_encryption_survives_restarts() {
    let lab = Lab::new();
    let config = lab.config("", &[OBJECT, PLAIN, NO_GC].concat(), "");
    let found = |dir: &str, mark| {
        let dir = lab.path(dir);
        lab.files_with("", mark).iter().any(|p| p.starts_with(&dir))
    };
    // The control for `assert_no_plaintext`: here the same search does find the marks.
    survives_restarts(&lab, &config, || {
        assert!(found("j", DATA_MARK) && found("j", NAME_MARK));
    });
    assert!(found("d", DATA_MARK) && found("m", NAME_MARK));
    assert_eq!(
        std::fs::read_to_string(lab.path("m/data-plane")).unwrap(),
        "object\n"
    );
}

#[test]
fn encrypted_data_survives_restarts_and_leaves_no_plaintext_on_disk() {
    let lab = Lab::new();
    lab.keygen("kek");
    let before = std::fs::read(lab.path("kek")).unwrap();
    let (code, text) = lab.run(&["keygen", "--out", lab.path("kek").to_str().unwrap()]);
    assert_eq!(code, Some(1), "{text}");
    assert!(text.contains("exists and was not changed"), "{text}");
    assert_eq!(std::fs::read(lab.path("kek")).unwrap(), before);

    let config = lab.config("", &[OBJECT, SEALED, NO_GC].concat(), DISK);
    survives_restarts(&lab, &config, || assert_no_plaintext(&lab));
    assert_no_plaintext(&lab);
}

/// A changed byte in a pack is found without anybody reading the file.
#[test]
fn damage_in_a_pack_is_found_by_a_check_on_request() {
    let lab = Lab::new();
    lab.keygen("kek");
    let admin = "[admin]\nsocket = \"@/admin.sock\"\n";
    let config = lab.config(
        "",
        &[OBJECT, SEALED, NO_GC].concat(),
        &[DISK, admin].concat(),
    );
    let s = lab.start(&config);
    let mut c = s.client();
    let fh = c.create("file");
    c.write(&fh, 0, &noise(9, 8 * MIB), false);
    c.commit(&fh);
    let packs = || lab.files_with("", ".nfpk");
    let nerofs = |line: &str| {
        let out = Command::new(env!("CARGO_BIN_EXE_nerofs"))
            .args(line.split_whitespace())
            .arg("--socket")
            .arg(lab.path("admin.sock"))
            .output()
            .unwrap();
        (
            out.status.code(),
            String::from_utf8(out.stdout).unwrap() + &String::from_utf8(out.stderr).unwrap(),
        )
    };
    drop(c);
    // Chunks that are not in a pack yet are not checked. The stop writes them.
    s.term();
    assert!(!packs().is_empty());
    let s = lab.start(&config);

    let check = || {
        let before = s.output().matches("target=LocalPacks").count();
        let (code, text) = nerofs("scrub start tank");
        assert_eq!(code, Some(0), "{text}");
        wait_until("the check", || {
            s.output()
                .matches("a check of the stored data ended")
                .count()
                > 0
                && s.output().matches("target=LocalPacks").count() > before
        });
        nerofs("scrub status tank")
    };
    let (code, text) = check();
    assert_eq!(code, Some(0), "{text}");
    assert!(!text.contains("plain files have no checksum"), "{text}");

    let pack = packs().remove(0);
    let mut bytes = std::fs::read(&pack).unwrap();
    let middle = bytes.len() / 2;
    bytes[middle] ^= 1;
    std::fs::write(&pack, bytes).unwrap();
    let (code, text) = check();
    assert_eq!(code, Some(4), "{text}");
    assert!(text.contains("DAMAGE FOUND"), "{text}");
    assert!(text.contains("damaged and not repaired: 1."), "{text}");
    let log = s.output();
    let line = log.lines().find(|l| l.contains("scrub finding")).unwrap();
    assert!(
        line.contains("tank") && line.contains("in pack 1"),
        "{line}"
    );
    wait_until("the alert", || {
        let (_, text) = nerofs("status");
        text.contains("a part of its stored data is damaged")
    });
    s.term();
}

/// The first snapshot by schedule comes with the start. A check at the same moment ends and finds nothing.
#[test]
fn a_check_and_a_scheduled_snapshot_run_together() {
    let lab = Lab::new();
    lab.keygen("kek");
    let table = "[dataset.snapshots]\nhourly = 24\ndaily = 30\nweekly = 0\nmonthly = 0\n";
    let admin = "[admin]\nsocket = \"@/admin.sock\"\n";
    let tables = [DISK, admin].concat();
    let without = lab.config("", &[OBJECT, SEALED].concat(), &tables);
    let config = lab.config("", &[OBJECT, SEALED, table].concat(), &tables);
    let s = lab.start(&without);
    let mut c = s.client();
    for i in 0..4 {
        let fh = c.create(&format!("f{i}"));
        c.write(&fh, 0, &noise(i, 4 * MIB), true);
    }
    drop(c);
    s.term();

    let s = lab.start(&config);
    let scrub = |verb: &str| {
        Command::new(env!("CARGO_BIN_EXE_nerofs"))
            .args(["scrub", verb, "tank", "--socket"])
            .arg(lab.path("admin.sock"))
            .output()
            .unwrap()
    };
    assert!(scrub("start").status.success());
    let mut c = s.client();
    let fh = c.create("late");
    c.write(&fh, 0, &noise(9, 4 * MIB), true);
    let ended = "a check of the stored data ended";
    wait_until("the check", || {
        s.output().contains("target=LocalPacks") && s.output().matches(ended).count() >= 4
    });
    wait_until("the snapshot", || s.output().contains("snapshot taken"));
    let status = scrub("status");
    let text = String::from_utf8_lossy(&status.stdout).into_owned();
    assert_eq!(status.status.code(), Some(0), "{text}");
    assert!(
        !text.contains("DAMAGE") && !text.contains("Note:"),
        "{text}"
    );
    assert!(!s.output().contains("scrub finding"), "{}", s.output());
    drop(c);
    s.term();
}

#[test]
fn an_openbao_key_holder_is_needed_at_start_and_only_then() {
    let lab = Lab::new();
    lab.secret_file("token", &format!("{BAO_TOKEN}\n"), BAO_TOKEN);
    let transit = Arc::new(Transit::default());
    let serve = |addr: &str| {
        let transit = Arc::clone(&transit);
        Http::start(addr.parse().unwrap(), move |r| transit.handle(r))
    };
    // An address of its own: nobody else takes the port while the server is down.
    let bao = serve("127.0.0.8:0");
    let addr = bao.addr.to_string();
    let holder = format!(
        "[[key_holder]]\nname = \"bao\"\nkind = \"openbao\"\nurl = \"http://{addr}\"\nmount = \"lab-transit\"\n\
         token_file = \"@/token\"\nallow_insecure_http_lab = true\n"
    );
    let dataset = [
        OBJECT,
        NO_GC,
        "key_holder = \"bao\"\nchunking = \"large\"\n",
    ]
    .concat();
    let config = lab.config("", &dataset, &holder);
    survives_restarts(&lab, &config, || assert_no_plaintext(&lab));
    assert_no_plaintext(&lab);
    assert!(transit.decrypted.load(Ordering::Acquire) >= 3);
    let keys = lock(&transit.keys).len();
    assert_eq!(keys, 1, "one wrapping key per dataset");

    // A running server does not need it.
    let s = lab.start(&config);
    drop(bao);
    let mut c = s.client();
    let fh = c.create("while-down");
    c.write(&fh, 0, b"written without OpenBao", true);
    s.term();
    lab.refused(&config, "OpenBao connect failed");

    let _bao = serve(&addr);
    let s = lab.start(&config);
    let mut c = s.client();
    let fh = c.find("while-down").unwrap();
    assert_eq!(c.read_all(&fh), b"written without OpenBao");
    s.term();

    // A token that is not accepted is an error too, and is not repeated.
    lab.secret_file(
        "token",
        "s.anotherTokenOfTheLab\n",
        "s.anotherTokenOfTheLab",
    );
    lab.refused(&config, "HTTP 403");
}

#[test]
fn an_s3_copy_is_uploaded_catches_up_after_an_outage_and_is_garbage_collected() {
    let lab = Lab::new();
    lab.keygen("kek");
    let s3 = S3::start();
    let tables = [DISK, &s3.table(&lab, "vault")].concat();
    let dataset = [OBJECT, SEALED, "s3 = \"far\"\ndrain_interval_secs = 1\n"].concat();
    let config = lab.config("", &[&dataset, NO_GC].concat(), &tables);
    let uploaded = "S3 copy is up to date";

    // Upload.
    let mut tree = Tree::new();
    let mut s = lab.start(&config);
    work(&mut s.client(), &mut tree, 1);
    s.wait_for(uploaded);
    wait_until("the first upload", || s3.bucket.bytes() > 5 * MIB);
    s.term();

    // The store is down: start, read, write.
    s3.bucket.set_down(true);
    let (objects, bytes) = (s3.bucket.count(), s3.bucket.bytes());
    let mut s = lab.start(&config);
    let mut c = s.client();
    verify(&mut c, &tree);
    work(&mut c, &mut tree, 2);
    verify(&mut c, &tree);
    s.wait_for("failed; will retry");
    assert!(s3.bucket.refused.load(Ordering::Acquire) > 0);
    assert_eq!(s3.bucket.count(), objects);

    // It returns: the backlog arrives without a restart.
    s3.bucket.set_down(false);
    s.wait_for(uploaded);
    wait_until("the backlog", || s3.bucket.bytes() > bytes + 5 * MIB);
    s.term();

    for (key, data) in lock(&s3.bucket.objects).iter() {
        assert!(key.starts_with("vault/lab/"), "{key}");
        for mark in [NAME_MARK, DATA_MARK] {
            let has = data.windows(mark.len()).any(|w| w == mark.as_bytes());
            assert!(!has && !key.contains(mark), "{mark} is readable in {key}");
        }
    }
    assert_no_plaintext(&lab);

    // Garbage collection after deletes.
    let gc = "gc_interval_secs = 1\ngc_grace_secs = 1\n";
    let config = lab.config("", &[&dataset, gc].concat(), &tables);
    let local = || {
        let d = lab.path("d");
        lab.dataset_files("")
            .iter()
            .filter(|(p, _)| p.starts_with(&d))
            .map(|(_, data)| data.len())
            .sum::<usize>()
    };
    let (objects, bytes, on_disk) = (s3.bucket.count(), s3.bucket.bytes(), local());
    let s = lab.start(&config);
    let mut c = s.client();
    let big: Vec<String> = tree
        .keys()
        .filter(|p| p.ends_with("-big"))
        .cloned()
        .collect();
    assert_eq!(big.len(), 2);
    for path in &big {
        c.remove(path);
        tree.remove(path);
    }
    wait_until("the store shrinks", || s3.bucket.bytes() + 9 * MIB < bytes);
    drop(c);
    // Files may vanish while the server compacts, so the sizes are read after it stopped.
    let mut c = s.client();
    verify(&mut c, &tree);
    s.term();
    let (left, local_left) = (s3.bucket.bytes(), local());
    eprintln!(
        "S3: {objects} objects, {bytes} bytes -> {} objects, {left} bytes; local: {on_disk} -> {local_left} bytes; answers: {:?}",
        s3.bucket.count(),
        lock(&s3.bucket.answers)
    );
    assert!(local_left + 9 * MIB < on_disk, "local space was not freed");
    assert!(
        lock(&s3.bucket.answers).contains_key("next page"),
        "no listing was longer than a page"
    );
    let s = lab.start(&config);
    verify(&mut s.client(), &tree);
    s.term();

    // The copy is complete: without the local packs, the files are read from the store.
    std::fs::rename(lab.path("d"), lab.path("d-away")).unwrap();
    let config = lab.config("", &[&dataset, NO_GC].concat(), &tables);
    // It may as well be a disk that is not mounted, so this needs a decision.
    lab.refused(&config, "is its disk mounted?");
    assert!(!lab.path("d").exists(), "a refused start made data_dir");
    std::fs::DirBuilder::new()
        .mode(0o700)
        .create(lab.path("d"))
        .unwrap();
    std::fs::copy(
        lab.path("m").join("dataset-id"),
        lab.path("d").join(".nerofs-dataset"),
    )
    .unwrap();
    let s = lab.start(&config);
    verify(&mut s.client(), &tree);
    s.term();
}

/// The alert `store-unreachable` lives on this: what the background work asks the store for tells how it is.
#[test]
fn the_health_of_a_dataset_says_whether_its_store_answers() {
    let lab = Lab::new();
    lab.keygen("kek");
    let s3 = S3::start();
    let config = lab.config(
        "",
        &[
            OBJECT,
            SEALED,
            "s3 = \"far\"\ngc_interval_secs = 1\ngc_grace_secs = 1\n",
        ]
        .concat(),
        &[DISK, &s3.table(&lab, "vault")].concat(),
    );
    let config = Config::from_toml_str(&std::fs::read_to_string(config).unwrap()).unwrap();
    let stack = NfsStack::open(&config).unwrap();
    let source = stack.health_sources().remove(0);
    let store = || source.sample().unwrap().store.unwrap();
    wait_until("an answer", || store().asked);
    assert_eq!(store().failing, None);
    s3.bucket.set_down(true);
    wait_until("two failures", || {
        store().failing.is_some_and(|d| d > Duration::ZERO)
    });
    s3.bucket.set_down(false);
    wait_until("another answer", || store().failing.is_none());
    stack.close().unwrap();
}

#[test]
fn a_changed_mode_key_or_store_is_refused_and_changes_nothing() {
    let lab = Lab::new();
    lab.keygen("kek");
    lab.keygen("other-kek");
    let s3 = S3::start();
    let store = s3.table(&lab, "vault");
    let sealed = [OBJECT, SEALED, NO_GC].concat();
    let far = [&sealed, "s3 = \"far\"\n"].concat();
    let far_tables = [DISK, &store].concat();

    // One dataset of each kind: tag, dataset keys, tables.
    let kinds = [
        ("native-", String::new(), String::new()),
        ("plain-", [OBJECT, PLAIN, NO_GC].concat(), String::new()),
        ("sealed-", sealed.clone(), DISK.to_owned()),
        ("far-", far.clone(), far_tables.clone()),
    ];
    let mut tree = Tree::new();
    small_work_all(&lab, &kinds, &mut tree);

    let wrong_kek = DISK.replace("@/kek", "@/other-kek");
    let other_bucket = [DISK, &s3.table(&lab, "elsewhere")].concat();
    for (tag, dataset, tables, needle) in [
        (
            "native-",
            [OBJECT, PLAIN].concat(),
            "",
            "created with mode = \"native\"",
        ),
        (
            "native-",
            sealed.clone(),
            DISK,
            "created with mode = \"native\"",
        ),
        (
            "plain-",
            String::new(),
            "",
            "created with mode = \"object\"",
        ),
        (
            "sealed-",
            String::new(),
            "",
            "created with mode = \"object\"",
        ),
        (
            "sealed-",
            [OBJECT, PLAIN].concat(),
            "",
            "created with encryption",
        ),
        (
            "plain-",
            sealed.clone(),
            DISK,
            "created with encryption = false, or its keys are lost",
        ),
        (
            "sealed-",
            sealed.clone(),
            &wrong_kek,
            "kek_file does not open the sealed keys",
        ),
        ("far-", sealed.clone(), DISK, "keep its `s3` key"),
        (
            "far-",
            far.clone(),
            &other_bucket,
            "points to another store",
        ),
    ] {
        let before = lab.dataset_files(tag);
        lab.refused(&lab.config(tag, &dataset, tables), needle);
        assert_same_files(&before, &lab.dataset_files(tag));
    }

    // The wrapped keys are gone: refused, and not made anew.
    let (keys, away) = (lab.path("sealed-m/keystore"), lab.path("keystore-away"));
    std::fs::rename(&keys, &away).unwrap();
    let config = lab.config("sealed-", &sealed, DISK);
    lab.refused(&config, "is missing: the dataset was created with");
    assert!(!keys.exists(), "a new keystore was made");
    std::fs::rename(&away, &keys).unwrap();

    // Secrets that others can read.
    for (file, tag, dataset, tables) in [
        ("kek", "sealed-", &sealed, DISK),
        ("s3.cred", "far-", &far, far_tables.as_str()),
    ] {
        let set = |mode| {
            std::fs::set_permissions(lab.path(file), PermissionsExt::from_mode(mode)).unwrap();
        };
        let config = lab.config(tag, dataset, tables);
        set(0o644);
        lab.refused(&config, "a secret must not be open to others");
        let (code, text) = lab.run(&["check", "--config", config.to_str().unwrap()]);
        assert_eq!(code, Some(1), "{text}");
        set(0o600);
    }

    // A second process with another dataset on the same key holder.
    let s = lab.start(&config);
    let second = lab.config("second-", &sealed, DISK);
    lab.refused(&second, "already in use");
    assert!(!lab.path("second-m").exists());
    verify(&mut s.client(), &tree);
    s.term();
    lab.start(&second).term();

    // Every dataset still opens and is complete.
    for (tag, dataset, tables) in &kinds {
        let s = lab.start(&lab.config(tag, dataset, tables));
        verify(&mut s.client(), &tree);
        s.term();
    }
}

fn small_work_all(lab: &Lab, kinds: &[(&str, String, String)], tree: &mut Tree) {
    for (tag, dataset, tables) in kinds {
        let s = lab.start(&lab.config(tag, dataset, tables));
        tree.clear();
        small_work(&mut s.client(), tree);
        s.term();
    }
}

/// The same files with the same content. Opening the database rewrites its own bookkeeping, so of
/// `metadata.redb` only the presence is compared; the test reopens every dataset at its end.
fn assert_same_files(before: &BTreeMap<PathBuf, Vec<u8>>, after: &BTreeMap<PathBuf, Vec<u8>>) {
    let names = |m: &BTreeMap<PathBuf, Vec<u8>>| m.keys().cloned().collect::<Vec<_>>();
    assert_eq!(names(before), names(after));
    for (path, data) in before {
        let same = path.ends_with("metadata.redb") || &after[path] == data;
        assert!(same, "{} changed", path.display());
    }
}

/// Besides the check at the end of every other server in this file: malformed secret files, whose
/// errors could quote them.
#[test]
fn secrets_are_never_printed() {
    let lab = Lab::new();
    lab.keygen("kek");
    let kek = std::fs::read_to_string(lab.path("kek")).unwrap();
    let s3 = S3::start();
    let tables = [DISK, &s3.table(&lab, "vault")].concat();
    let dataset = [OBJECT, SEALED, "s3 = \"far\"\ndrain_interval_secs = 1\n"].concat();
    let config = lab.config("", &dataset, &tables);

    // Positive control: the search works on this kind of output.
    let mut s = lab.start(&config);
    small_work(&mut s.client(), &mut Tree::new());
    s.wait_for("S3 copy is up to date");
    let text = s.output();
    assert!(text.contains("DEBUG"), "not at debug level:\n{text}");
    assert!(text.contains("nerofs-server ready"));
    s3.bucket.set_down(true);
    let fh = s.client().create("one-more");
    s.client().write(&fh, 0, b"x", true);
    s.wait_for("will retry");
    s.term();

    let trace = std::fs::read_to_string(&config)
        .unwrap()
        .replace("level = \"debug\"", "level = \"trace\"");
    std::fs::write(&config, trace).unwrap();
    s3.bucket.set_down(false);
    let mut s = lab.start(&config);
    s.wait_for("S3 copy is up to date");
    s.term();

    for (content, needle) in [
        (format!("{S3_SECRET}\n"), "expected `name = value`"),
        (format!("{S3_SECRET} = x\n"), "the name must be"),
        (
            format!("secret_access_key = {S3_SECRET}\n"),
            "access_key_id is missing",
        ),
    ] {
        lab.secret_file("s3.cred", &content, S3_SECRET);
        lab.refused(&config, needle);
    }
    s3.table(&lab, "vault");
    let part = &kek[..60];
    for content in [format!("{part}\n"), format!("{part}zzzz\n")] {
        lab.secret_file("kek", &content, part);
        lab.refused(&config, "not a root key");
    }

    let holder = "[[key_holder]]\nname = \"bao\"\nkind = \"openbao\"\nurl = \"http://127.0.0.1:1\"\n\
                  token_file = \"@/token\"\nallow_insecure_http_lab = true\n";
    let config = lab.config("bao-", &[OBJECT, "key_holder = \"bao\"\n"].concat(), holder);
    lab.secret_file("token", &format!("{BAO_TOKEN}\r\nmore\n"), BAO_TOKEN);
    lab.refused(&config, "OpenBao token");
}

#[test]
fn switch_profile_changes_the_name_rules_unless_names_collide() {
    let lab = Lab::new();
    let posix = lab.config("", "", "");
    let mixed = lab.config("", "profile = \"mixed\"", "");
    let switch = |config: &Path| {
        let config = config.to_str().unwrap();
        lab.run(&[
            "switch-profile",
            "--config",
            config,
            "--dataset",
            "tank",
            "--to",
            "mixed",
        ])
    };

    let s = lab.start(&posix);
    let mut c = s.client();
    for (name, data) in [("A", b"upper"), ("a", b"lower"), ("Other", b"third")] {
        let fh = c.create(name);
        c.write(&fh, 0, data, true);
    }
    // Not while the server runs.
    let (code, text) = switch(&posix);
    assert_eq!(code, Some(1), "{text}");
    s.term();

    let (code, text) = switch(&posix);
    assert_eq!(code, Some(1), "{text}");
    assert!(text.contains("\"A\"") && text.contains("\"a\""), "{text}");
    assert!(!text.contains("Other"), "{text}");
    eprintln!("refused: {text}");

    // Nothing changed: still case-sensitive.
    let s = lab.start(&posix);
    let mut c = s.client();
    for (name, data) in [("A", b"upper"), ("a", b"lower")] {
        let fh = c.find(name).unwrap();
        assert_eq!(c.read_all(&fh), data);
    }
    assert!(c.find("other").is_none());
    c.rename("a", "b");
    s.term();

    let (code, text) = switch(&posix);
    assert_eq!(code, Some(0), "{text}");
    // The configuration has to follow.
    lab.refused(&posix, "does not match configured");
    let s = lab.start(&mixed);
    let mut c = s.client();
    for (name, data) in [("a", b"upper"), ("B", b"lower"), ("oTHER", b"third")] {
        let fh = c.find(name).unwrap();
        assert_eq!(c.read_all(&fh), data, "{name}");
    }
    let names: Vec<String> = c.list(&c.root.clone()).into_iter().map(|e| e.0).collect();
    assert_eq!(names.len(), 3);
    assert!(
        ["A", "Other", "b"]
            .iter()
            .all(|n| names.iter().any(|m| m == n)),
        "case is preserved: {names:?}"
    );
    assert_ne!(c.make("A", false).0, OK);
    assert_ne!(c.make("OTHER", false).0, OK);
    s.term();
}

#[test]
fn writers_wait_only_briefly_for_garbage_collection() {
    const BIG: usize = 64 * MIB;
    let lab = Lab::new();
    lab.keygen("kek");
    let gc = "gc_interval_secs = 1\ngc_grace_secs = 0\n";
    let config = lab.config("", &[OBJECT, SEALED, gc].concat(), DISK);
    let s = lab.start(&config);
    let mut c = s.client();
    let mut small = s.client();
    let stop = AtomicBool::new(false);

    let latencies = std::thread::scope(|scope| {
        let writer = scope.spawn(|| {
            let mut all: Vec<Duration> = Vec::new();
            while !stop.load(Ordering::Acquire) {
                let started = Instant::now();
                let fh = small.create(&format!("small{}", all.len()));
                let created = started.elapsed();
                small.write(&fh, 0, DATA_MARK.as_bytes(), true);
                all.extend([created, started.elapsed() - created]);
            }
            all
        });
        // Stops the writer when an assertion below fails, or the scope would never end.
        struct Stop<'a>(&'a AtomicBool);
        impl Drop for Stop<'_> {
            fn drop(&mut self) {
                self.0.store(true, Ordering::Release);
            }
        }
        let _stop = Stop(&stop);
        let passes = || s.output().matches("garbage collection finished").count();
        let wait_for_pass = || {
            // The next pass may have started before the data was there; the one after has not.
            let target = passes() + 2;
            wait_until("a collection", || passes() >= target);
        };
        // Whole packs die at the end; before that, packs that are half dead are rewritten.
        let fh = c.create("big");
        c.write(&fh, 0, &noise(1, BIG), false);
        c.commit(&fh);
        for seed in [2, 3] {
            for (i, part) in noise(seed, BIG).chunks(2 * MIB).enumerate().step_by(2) {
                c.write(&fh, (i * 2 * MIB) as u64, part, false);
            }
            c.commit(&fh);
            wait_for_pass();
        }
        c.remove("big");
        let freed = || {
            s.output()
                .lines()
                .filter_map(|l| {
                    let n = l.split("local_bytes_freed=").nth(1)?;
                    n.split(' ').next()?.parse::<usize>().ok()
                })
                .sum::<usize>()
        };
        // Not all 128 MiB: what is overwritten before it was stored never reaches a pack.
        wait_until("the space is freed", || freed() >= BIG);
        stop.store(true, Ordering::Release);
        writer.join().unwrap()
    });
    let passes: Vec<u64> = s
        .output()
        .lines()
        .filter(|l| l.contains("garbage collection finished"))
        .filter_map(|l| l.split("millis=").nth(1)?.split(' ').next()?.parse().ok())
        .collect();
    s.term();

    let mut sorted = latencies.clone();
    sorted.sort_unstable();
    let longest = *sorted.last().unwrap();
    let build = if cfg!(debug_assertions) {
        "debug"
    } else {
        "release"
    };
    eprintln!(
        "GC pause ({build}): longest call {longest:?}, median {:?}, {} CREATE and WRITE calls; {} passes, longest {} ms",
        sorted[sorted.len() / 2],
        sorted.len(),
        passes.len(),
        passes.iter().max().unwrap()
    );
    assert!(longest < Duration::from_secs(10), "{longest:?}");
}

/// Fills a dataset of the smallest size (1 GiB) to its limit: about 900 MiB of writes, so it runs only
/// on request, best with `--release`.
#[test]
#[ignore = "writes about 2 GiB"]
fn a_full_dataset_refuses_writes_and_recovers_after_deletes() {
    const NFS3ERR_NOSPC: u32 = 28;
    const FILE: usize = 16 * MIB;
    let lab = Lab::new();
    lab.keygen("kek");
    let gc = "gc_interval_secs = 1\ngc_grace_secs = 0\n";
    let config = lab.config("", &[OBJECT, SEALED, gc].concat(), DISK);
    let fill = |c: &mut Client, round: u64| -> usize {
        let mut files = 0;
        loop {
            let (status, fh) = c.make(&format!("r{round}-{files}"), false);
            if status == NFS3ERR_NOSPC {
                return files;
            }
            assert_eq!(status, OK);
            for (i, part) in noise(round * 1000 + files as u64, FILE)
                .chunks(MIB / 2)
                .enumerate()
            {
                match c.try_write(&fh, (i * MIB / 2) as u64, part, false) {
                    OK => {}
                    NFS3ERR_NOSPC => return files,
                    other => panic!("status {other}"),
                }
            }
            files += 1;
            assert!(files < 100, "the limit is never reached");
        }
    };
    let s = lab.start(&config);
    let mut c = s.client();
    let first = fill(&mut c, 1);
    eprintln!("full after {first} files of 16 MiB");
    assert!(first >= 40, "{first}");
    // Reads and deletes work, also after a crash in this state.
    let check = |c: &mut Client, i: usize| {
        let fh = c.find(&format!("r1-{i}")).unwrap();
        assert!(c.read_all(&fh) == noise(1000 + i as u64, FILE), "file {i}");
    };
    check(&mut c, first - 1);
    drop(c);
    s.kill();
    let s = lab.start(&config);
    let mut c = s.client();
    check(&mut c, 0);
    check(&mut c, first - 1);
    for i in 0..first / 2 {
        c.remove(&format!("r1-{i}"));
    }
    // The space comes back without a restart.
    let mut round = 1;
    let mut second = 0;
    wait_until("room for new files", || {
        round += 1;
        second += fill(&mut c, round);
        second >= first / 3
    });
    eprintln!("then {second} more files");
    for i in first / 2..first {
        check(&mut c, i);
    }
    assert!(!s.output().contains("read-only"), "the dataset failed");
    s.term();
}

/// Small edits must not fill a dataset of the smallest size (1 GiB) with copies of the chunks they
/// change and so stop it. After each workload the server is killed and must start and serve what it
/// had accepted.
fn small_edits_never_stop_the_dataset(
    gc: &str,
    work: impl FnOnce(&mut Client) -> (Vec<u8>, Vec<u8>),
) {
    let lab = Lab::new();
    lab.keygen("kek");
    let config = lab.config("", &[OBJECT, SEALED, gc].concat(), DISK);
    let s = lab.start(&config);
    let mut c = s.client();
    let (fh, want) = work(&mut c);
    c.commit(&fh);
    drop(c);
    let out = s.output();
    assert!(!out.contains("ERROR"), "{out}");
    s.kill();
    let s = lab.start(&config);
    let mut c = s.client();
    let got = c.read_all(&fh);
    assert_eq!(got.len(), want.len());
    assert!(got == want, "the content differs");
    // It still takes writes.
    let other = c.create("other");
    assert_eq!(c.try_write(&other, 0, &noise(3, 4096), true), OK);
    drop(c);
    s.term();
}

#[test]
#[ignore = "logs about 100 MiB; run with --release"]
fn one_block_overwritten_again_and_again_does_not_fill_the_dataset() {
    for gc in ["", NO_GC] {
        small_edits_never_stop_the_dataset(gc, |c| {
            let fh = c.create("f");
            let mut want = noise(1, MIB);
            c.write(&fh, 0, &want, true);
            for n in 0..25_000u64 {
                let block = noise(n, 4096);
                assert_eq!(c.try_write(&fh, 8192, &block, false), OK, "write {n}");
                want[8192..8192 + 4096].copy_from_slice(&block);
            }
            (fh, want)
        });
    }
}

#[test]
#[ignore = "writes about 1 GiB; run with --release"]
fn scattered_small_overwrites_are_refused_before_they_stop_the_dataset() {
    const NFS3ERR_NOSPC: u32 = 28;
    small_edits_never_stop_the_dataset(NO_GC, |c| {
        let fh = c.create("f");
        let mut want = Vec::new();
        for i in 0..600u64 {
            let part = noise(i, MIB);
            c.write(&fh, i * MIB as u64, &part, false);
            want.extend_from_slice(&part);
        }
        c.commit(&fh);
        let mut taken = 0;
        for n in 0..4800u64 {
            let at = (n * 7919 % 4800) * (128 << 10);
            let block = noise(n, 4096);
            match c.try_write(&fh, at, &block, false) {
                OK => {
                    let at = usize::try_from(at).unwrap();
                    want[at..at + 4096].copy_from_slice(&block);
                    taken += 1;
                }
                NFS3ERR_NOSPC => break,
                other => panic!("write {n}: status {other}"),
            }
        }
        eprintln!("{taken} of 4800 overwrites were accepted");
        assert!(taken > 200, "{taken}");
        (fh, want)
    });
}

#[test]
#[ignore = "writes about 1 GiB; run with --release"]
fn truncating_a_file_of_a_full_dataset_does_not_stop_it() {
    const NFS3ERR_NOSPC: u32 = 28;
    small_edits_never_stop_the_dataset(NO_GC, |c| {
        let fh = c.create("f");
        let mut want = Vec::new();
        loop {
            let part = noise(want.len() as u64, MIB);
            match c.try_write(&fh, want.len() as u64, &part, false) {
                OK => want.extend_from_slice(&part),
                NFS3ERR_NOSPC => break,
                other => panic!("status {other}"),
            }
        }
        eprintln!("full after {} MiB", want.len() / MIB);
        let mut cut = 0;
        for _ in 0..3000 {
            let mut w = XdrWriter::new();
            w.opaque(&fh).bool(false).bool(false).bool(false);
            w.bool(true).u64(want.len() as u64 - 1);
            w.u32(0).u32(0).bool(false);
            match c.call(NFS, 2, &finish(&mut w)).0 {
                OK => {
                    want.pop();
                    cut += 1;
                }
                NFS3ERR_NOSPC => break,
                other => panic!("status {other}"),
            }
        }
        eprintln!("{cut} of 3000 truncates were accepted");
        (fh, want)
    });
}

/// Starts the server and returns its output; it must refuse to start.
fn refused(lab: &Lab, config: &Path) -> String {
    let mut s = lab.spawn(config);
    s.wait_exit();
    let out = s.output();
    assert!(!out.contains("nerofs-server ready"), "it started:\n{out}");
    out
}

/// The server starts while a restore is only partly done. It must not take the dataset for a new
/// one: that would replace the key that opens the rest of the backup.
#[test]
fn a_partly_restored_encrypted_dataset_is_refused_and_keeps_its_key() {
    let parts: [&[&str]; 4] = [
        &["m/dataset-id"],
        &["m/dataset-id", "m/keystore/keystore.nfks"],
        &["m/dataset-id", "m/data-dir-marked", "m/data-plane"],
        &["m/dataset-id", "d/.nerofs-dataset"],
    ];
    let lab = Lab::new();
    lab.keygen("kek");
    let config = lab.config("", &[OBJECT, SEALED, NO_GC].concat(), DISK);
    let mut tree = Tree::new();
    let s = lab.start(&config);
    small_work(&mut s.client(), &mut tree);
    s.term();
    for d in ["j", "m", "d"] {
        std::fs::rename(lab.path(d), lab.path(&format!("backup-{d}"))).unwrap();
    }
    for part in parts {
        for d in ["j", "m", "d"] {
            std::fs::create_dir(lab.path(d)).unwrap();
            std::fs::set_permissions(lab.path(d), PermissionsExt::from_mode(0o700)).unwrap();
        }
        for file in part {
            let to = lab.path(file);
            std::fs::create_dir_all(to.parent().unwrap()).unwrap();
            std::fs::copy(lab.path(&format!("backup-{file}")), to).unwrap();
        }
        // Twice: the first attempt must not leave anything that the second one trusts.
        for _ in 0..2 {
            let out = refused(&lab, &config);
            assert!(
                out.contains("restore") || out.contains("is its disk mounted?"),
                "{part:?}: {out}"
            );
        }
        for d in ["j", "m", "d"] {
            std::fs::remove_dir_all(lab.path(d)).unwrap();
        }
    }
    for d in ["j", "m", "d"] {
        std::fs::rename(lab.path(&format!("backup-{d}")), lab.path(d)).unwrap();
    }
    let s = lab.start(&config);
    verify(&mut s.client(), &tree);
    s.term();
}

#[test]
fn an_object_dataset_never_opens_as_native_without_its_mark() {
    let lab = Lab::new();
    let config = lab.config("", &[OBJECT, PLAIN, NO_GC].concat(), "");
    // The journal directory may be the root of a file system of its own.
    std::fs::create_dir_all(lab.path("j/lost+found")).unwrap();
    std::fs::set_permissions(lab.path("j"), PermissionsExt::from_mode(0o700)).unwrap();
    let mut tree = Tree::new();
    let mark = lab.path("m/data-plane");
    let saved = lab.path("saved-mark");
    // Killed before the first checkpoint, all data is in the journal only.
    for clean in [false, true] {
        let s = lab.start(&config);
        if clean {
            s.term();
        } else {
            small_work(&mut s.client(), &mut tree);
            s.kill();
        }
        std::fs::rename(&mark, &saved).unwrap();
        let out = refused(&lab, &lab.config("", "", ""));
        assert!(out.contains("mode = "), "{out}");
        std::fs::rename(&saved, &mark).unwrap();
    }
    let s = lab.start(&lab.config("", &[OBJECT, PLAIN, NO_GC].concat(), ""));
    verify(&mut s.client(), &tree);
    s.term();
}

fn copy_dir(from: &Path, to: &Path) {
    let status = Command::new("cp").arg("-a").arg(from).arg(to).status();
    assert!(status.unwrap().success());
}

/// Puts new, empty directories in the place of those of the dataset.
fn empty_dirs(lab: &Lab) {
    for d in ["j", "m", "d"] {
        let _ = std::fs::remove_dir_all(lab.path(d));
        std::fs::create_dir(lab.path(d)).unwrap();
        std::fs::set_permissions(lab.path(d), PermissionsExt::from_mode(0o700)).unwrap();
    }
}

fn restore_backup(lab: &Lab) {
    for d in ["j", "m", "d"] {
        std::fs::remove_dir_all(lab.path(d)).unwrap();
        copy_dir(&lab.path(&format!("backup-{d}")), &lab.path(d));
    }
}

/// `metadata_dir` was copied during the first start. Starting from that copy looks like going on with
/// an interrupted first start, but the dataset has been in use since.
#[test]
fn a_copy_made_during_the_first_start_harms_neither_the_key_nor_the_store() {
    let lab = Lab::new();
    lab.keygen("kek");
    let s3 = S3::start();
    let dataset = [
        OBJECT,
        SEALED,
        "s3 = \"far\"\ndrain_interval_secs = 1\ngc_interval_secs = 1\ngc_grace_secs = 0\n",
    ]
    .concat();
    let tables = [DISK, &s3.table(&lab, "vault")].concat();
    let config = lab.config("", &dataset, &tables);
    let mut tree = Tree::new();
    let mut s = lab.start(&config);
    small_work(&mut s.client(), &mut tree);
    s.wait_for("S3 copy is up to date");
    s.term();
    for d in ["j", "m", "d"] {
        copy_dir(&lab.path(d), &lab.path(&format!("backup-{d}")));
    }
    let objects = s3.bucket.count();
    assert!(objects > 0);
    for with_keys in [false, true] {
        empty_dirs(&lab);
        for f in ["dataset-id", "nfs-handle-keys", "data-plane"] {
            copy_dir(&lab.path("backup-m").join(f), &lab.path("m").join(f));
        }
        if with_keys {
            copy_dir(&lab.path("backup-m/keystore"), &lab.path("m/keystore"));
        }
        copy_dir(&lab.path("m/dataset-id"), &lab.path("m/first-start"));
        let mut s = lab.start(&config);
        let mut c = s.client();
        let root = c.root.clone();
        assert!(c.list(&root).is_empty());
        drop(c);
        for _ in 0..2 {
            s.wait_for("garbage collection finished");
        }
        s.term();
        let id = |dir: &str| std::fs::read(lab.path(dir).join("dataset-id")).unwrap();
        assert_ne!(id("m"), id("backup-m"));
        assert!(s3.bucket.count() >= objects);
        restore_backup(&lab);
        // Only the store has the data now.
        for entry in std::fs::read_dir(lab.path("d")).unwrap() {
            let path = entry.unwrap().path();
            if path.extension().is_some_and(|e| e == "nfpk") {
                std::fs::remove_file(path).unwrap();
            }
        }
        let s = lab.start(&config);
        verify(&mut s.client(), &tree);
        s.term();
    }
}

/// An offline command works on what is there: no dataset, no key file and no directory is made.
#[test]
fn an_offline_command_starts_nothing() {
    let lab = Lab::new();
    lab.keygen("kek");
    let config = lab.config("", &[OBJECT, SEALED, NO_GC].concat(), DISK);
    let switch = |needle: &str| {
        let file = config.to_str().unwrap();
        let (code, text) = lab.run(&[
            "switch-profile",
            "--config",
            file,
            "--dataset",
            "tank",
            "--to",
            "windows",
        ]);
        assert!(code == Some(1) && text.contains(needle), "{text}");
    };
    switch("cannot inspect");
    for dir in ["holder", "j", "m", "d"] {
        assert!(!lab.path(dir).exists(), "{dir}");
    }

    // A first start that stopped after it chose the id.
    std::fs::create_dir(lab.path("m")).unwrap();
    std::fs::set_permissions(lab.path("m"), PermissionsExt::from_mode(0o700)).unwrap();
    std::fs::create_dir(lab.path("m/remote-target")).unwrap();
    let warning = "a new key file is started";
    lab.refused(&config, warning);
    lab.refused(&config, "remote-target");
    std::fs::remove_dir(lab.path("m/remote-target")).unwrap();
    assert!(lab.path("m/first-start").exists());
    switch("has never been started");
    assert!(lab.path("m/first-start").exists());

    let s = lab.start(&config);
    // The keys are held as long as the dataset is open.
    let keys = std::fs::File::open(lab.path("m/keystore/keystore.lock")).unwrap();
    keys.try_lock().unwrap_err();
    s.term();
    keys.try_lock().unwrap();
    drop(keys);
    let s = lab.start(&config);
    assert!(!s.output().contains(warning), "{}", s.output());
    s.term();

    // The disk of the key holder is not mounted.
    std::fs::rename(lab.path("holder"), lab.path("away")).unwrap();
    switch("weks.sealed is missing");
    assert!(!lab.path("holder").exists());
}

/// The admin channel serves a dataset of either kind.
#[test]
fn the_nerofs_command_manages_an_encrypted_dataset() {
    let lab = Lab::new();
    lab.keygen("kek");
    let admin = [DISK, ADMIN].concat();
    let config = lab.config("", &[OBJECT, SEALED, NO_GC].concat(), &admin);
    let nerofs = |line: &str, needle: &str| {
        let (code, text) = lab.nerofs(line);
        assert!(code == Some(0) && text.contains(needle), "{text}");
    };
    let mut tree = Tree::new();
    let s = lab.start(&config);
    nerofs("status", "Dataset tank");
    nerofs("status", "works");
    nerofs("quota on tank --yes", "Quotas are on");
    nerofs("quota set tank --user 1234 --space 5GiB", "5.0 GiB");
    small_work(&mut s.client(), &mut tree);
    nerofs("quota check tank", "are correct");
    s.term();
    let s = lab.start(&config);
    nerofs("quota show tank --user 1234", "5.0 GiB");
    nerofs("quota check tank", "are correct");
    verify(&mut s.client(), &tree);
    s.term();
}

/// One request to the admin socket, without the help of `nerofs`: status code and body.
fn ask_admin(lab: &Lab, method: &str, path: &str, body: &str) -> (u16, String) {
    ask_socket(&lab.path("admin.sock"), method, path, body)
}

fn ask_socket(socket: &Path, method: &str, path: &str, body: &str) -> (u16, String) {
    let mut s = std::os::unix::net::UnixStream::connect(socket).unwrap();
    let length = body.len();
    write!(
        s,
        "{method} {path} HTTP/1.1\r\nhost: localhost\r\ncontent-type: application/json\r\n\
         content-length: {length}\r\n\r\n{body}"
    )
    .unwrap();
    let mut text = String::new();
    s.read_to_string(&mut text).unwrap();
    let (head, body) = text.split_once("\r\n\r\n").unwrap();
    let status = head.split(' ').nth(1).unwrap().parse().unwrap();
    (status, body.to_owned())
}

/// Killed while a person's file comes back: right after the next start they ask again and have it, however often that
/// happens, and never see half of one.
#[test]
fn a_person_brings_a_file_back_right_after_each_kill() {
    let lab = Lab::new();
    lab.keygen("kek");
    let config = lab.config(
        "",
        &[OBJECT, SEALED].concat(),
        &[
            DISK,
            ADMIN,
            "versions_socket = \"@/door/my.sock\"\nversions_shares = [\"mine\"]\n\
             [[export]]\nname = \"mine\"\ndataset = \"tank\"\nzones = [\"lan\"]\nrequire_reserved_port = false\n\
             all_squash = true\nanon_uid = 1000\nanon_gid = 1000\n",
        ]
        .concat(),
    );
    std::fs::create_dir(lab.path("door")).unwrap();
    std::fs::set_permissions(lab.path("door"), PermissionsExt::from_mode(0o700)).unwrap();
    let ask = |method: &str, path: &str, body: &str| {
        let (status, text) = ask_socket(&lab.path("door/my.sock"), method, path, body);
        let answer: serde_json::Value = serde_json::from_str(&text).unwrap();
        (status, answer)
    };
    let photo = noise(7, 12 * MIB + 77);
    let s = lab.start(&config);
    let mut c = s.client();
    let fh = c.create("photo.jpg");
    c.write(&fh, 0, &photo, true);
    let (code, text) = lab.nerofs("snapshot create tank before");
    assert_eq!(code, Some(0), "{text}");
    c.remove("photo.jpg");
    drop(c);
    s.kill();

    let mut cut = 0;
    // More rounds than a share had turns in an hour before.
    for wait in [0, 2, 5, 10, 15, 20, 30, 40, 60, 90] {
        let s = lab.start(&config);
        let (_, days) = ask("GET", "/v1/my/mine/days", "");
        let day = days["days"][0]["id"].as_str().unwrap();
        let recover = format!("/v1/my/mine/days/{day}/recover");
        let begin = || {
            let (status, job) = ask("POST", &recover, "{\"path\":\"/photo.jpg\"}");
            assert_eq!(status, 202, "{job}");
            format!("/v1/my/mine/jobs/{}", job["id"].as_str().unwrap())
        };
        let job = begin();
        std::thread::sleep(Duration::from_millis(wait));
        let is_done = ask("GET", &job, "").1["state"] == "done";
        cut += usize::from(!is_done);
        s.kill();

        let s = lab.start(&config);
        let mut c = s.client();
        let copies = |c: &mut Client| {
            let root = c.root.clone();
            let mut all = c.list(&root);
            all.retain(|f| f.2 != DIRECTORY);
            all
        };
        let before = copies(&mut c);
        assert!(before.len() <= 1 && (!is_done || before.len() == 1));
        // The server was started this moment.
        let job = begin();
        wait_until("the copy", || {
            let now = ask("GET", &job, "").1;
            assert_ne!(now["state"], "failed", "{now}");
            now["state"] == "done"
        });
        let root = c.root.clone();
        assert_eq!(
            c.list(&root).len(),
            before.len() + 1,
            "something was left behind"
        );
        for (name, fh, ..) in copies(&mut c) {
            assert!(c.read_all(&fh) == photo, "{name} after {wait} ms");
            c.remove(&name);
        }
        drop(c);
        s.kill();
    }
    assert!(cut >= 2, "{cut} of the recoveries were cut off");
}

#[test]
fn snapshots_are_listed_taken_and_deleted_by_command() {
    let lab = Lab::new();
    lab.keygen("kek");
    let schedule = "[dataset.snapshots]\nhourly = 24\ndaily = 30\nweekly = 0\nmonthly = 0\n";
    let config = lab.config(
        "",
        &[OBJECT, SEALED, schedule].concat(),
        &[DISK, ADMIN, "view_socket = \"@/view/view.sock\"\n"].concat(),
    );
    std::fs::create_dir(lab.path("view")).unwrap();
    std::fs::set_permissions(lab.path("view"), PermissionsExt::from_mode(0o700)).unwrap();
    let run = |line: &str, code: i32, needle: &str| {
        let (got, text) = lab.nerofs(line);
        assert!(
            got == Some(code) && text.contains(needle),
            "{line}: {got:?} {text}"
        );
        text
    };
    let mut tree = Tree::new();
    let s = lab.start(&config);
    small_work(&mut s.client(), &mut tree);
    // The line may come before the server is ready or after.
    let auto = || {
        let log = s.output();
        let line = log.lines().find(|l| l.contains("snapshot taken"))?;
        line.split("name=").nth(1).map(str::to_owned)
    };
    wait_until("the first snapshot", || auto().is_some());
    let auto = auto().unwrap();

    let text = run("snapshot list tank", 0, "1 of at most 256");
    assert!(
        text.contains("each of 24 hours, 30 days") && text.contains(&auto),
        "{text}"
    );
    run(
        "snapshot create tank before-update",
        0,
        "stays until you delete it",
    );
    run("snapshot create tank before-update", 1, "exists already");
    run("snapshot create tank auto-mine", 1, "belong to");
    run("snapshot create tank a/b", 1, "letters without accents");
    let text = run("snapshot list tank", 0, "2 of at most 256");
    assert!(
        text.contains("by hand           before-update")
            && text.contains("by schedule       auto-"),
        "{text}"
    );

    // Only the exact name deletes, and nobody is asked who cannot answer.
    run("snapshot delete tank before", 1, "no snapshot with that");
    run("snapshot delete tank before-update", 2, "--confirm NAME");
    run(
        "snapshot delete tank before-update --confirm before",
        1,
        "nothing was deleted",
    );
    // The server insists on it too, whoever asks.
    let (status, list) = ask_admin(&lab, "GET", "/v1/datasets/tank/snapshots", "");
    assert_eq!(status, 200);
    let id = |name: &str| {
        let before = list.split(&format!("\",\"name\":\"{name}\"")).next();
        before.unwrap().rsplit('"').next().unwrap().to_owned()
    };
    let path = format!("/v1/datasets/tank/snapshots/{}", id("before-update"));
    for (path, body, want, code) in [
        (path.as_str(), "", 400, "bad_request"),
        (path.as_str(), "{}", 400, "bad_request"),
        (
            path.as_str(),
            r#"{"confirm":"tank@before-update","force":true}"#,
            400,
            "bad_request",
        ),
        (
            path.as_str(),
            r#"{"confirm":"before-update"}"#,
            409,
            "not_confirmed",
        ),
        (
            path.as_str(),
            &format!(r#"{{"confirm":"tank@{auto}"}}"#),
            409,
            "not_confirmed",
        ),
        (
            "/v1/datasets/tank/snapshots/1",
            r#"{"confirm":"tank@before-update"}"#,
            404,
            "no_such_snapshot",
        ),
        (
            "/v1/datasets/tank/snapshots/0x1",
            r#"{"confirm":"tank@before-update"}"#,
            400,
            "bad_request",
        ),
    ] {
        let (status, text) = ask_admin(&lab, "DELETE", path, body);
        assert!(
            status == want && text.contains(code),
            "{path} {body}: {status} {text}"
        );
    }
    run("snapshot list tank", 0, "2 of at most 256");
    // Kept from the schedule and given back; one by hand stays anyway.
    run(
        "snapshot keep tank before-update",
        0,
        "did not take snapshot",
    );
    run("snapshot keep tank before", 1, "no snapshot with that");
    let text = run(&format!("snapshot keep tank {auto}"), 0, "is kept until");
    assert!(text.contains(&format!("snapshot release tank {auto}")));
    let text = run("snapshot list tank", 0, "is kept until you delete it");
    assert_eq!(text.matches("is kept").count(), 1, "{text}");
    run(
        &format!("snapshot release tank {auto}"),
        0,
        "belongs to the schedule",
    );
    let text = run("snapshot list tank", 0, &auto);
    assert!(!text.contains("is kept"), "{text}");

    run(
        "snapshot delete tank before-update --confirm before-update",
        0,
        "is deleted",
    );
    run(
        &format!("snapshot create tank {}", "x".repeat(64)),
        0,
        "is taken",
    );
    // One of the schedule goes in the same way.
    run(
        &format!("snapshot delete tank {auto} --confirm {auto}"),
        0,
        "is deleted",
    );
    let out = s.output();
    for event in ["admin_started", "admin_done"] {
        let noted = |l: &str| {
            l.contains(event) && l.contains("snapshot_delete") && l.contains("before-update")
        };
        assert!(out.lines().any(noted), "{event}: {out}");
    }
    // The page may look, and nothing else.
    let list = "/v1/datasets/tank/snapshots";
    let (status, text) = ask_socket(&lab.path("view/view.sock"), "GET", list, "");
    assert!(status == 200 && text.contains(&"x".repeat(64)), "{text}");
    let new = r#"{"name":"y"}"#;
    assert_eq!(
        ask_socket(&lab.path("view/view.sock"), "POST", list, new).0,
        403
    );
    s.kill();

    // Without the schedule, which would take another one at once.
    let config = lab.config("", &[OBJECT, SEALED].concat(), &[DISK, ADMIN].concat());
    let s = lab.start(&config);
    let text = run("snapshot list tank", 0, &"x".repeat(64));
    assert!(
        text.contains("1 of at most 256") && text.contains("None is taken by schedule"),
        "{text}"
    );
    assert!(
        !text.contains("before-update") && !text.contains(&format!("{auto}\n")),
        "{text}"
    );
    verify(&mut s.client(), &tree);
    s.term();
}

/// Somebody saves over a file, looks which versions there are, and gets the old one back beside the new.
#[test]
fn an_old_file_and_a_folder_come_back_by_command() {
    let lab = Lab::new();
    lab.keygen("kek");
    let view = "view_socket = \"@/view/view.sock\"\n";
    let config = lab.config(
        "",
        &[OBJECT, SEALED].concat(),
        &[DISK, ADMIN, view].concat(),
    );
    std::fs::create_dir(lab.path("view")).unwrap();
    std::fs::set_permissions(lab.path("view"), PermissionsExt::from_mode(0o700)).unwrap();
    let run = |line: &str, code: i32, needle: &str| {
        let (got, text) = lab.nerofs(line);
        assert!(
            got == Some(code) && text.contains(needle),
            "{line}: {got:?} {text}"
        );
        text
    };
    let s = lab.start(&config);
    let mut c = s.client();
    let plan = c.create("plan.txt");
    let old: Vec<u8> = (0..3_000_000_u32)
        .map(|n| n.wrapping_mul(n).to_le_bytes()[1])
        .collect();
    c.write(&plan, 0, &old, true);
    run(
        "snapshot create tank monday",
        0,
        "snapshot recover tank monday PATH",
    );
    c.write(&plan, 0, b"saved over it by mistake", true);
    run("snapshot create tank tuesday", 0, "");
    let today = c.read_all(&plan);

    let text = run(
        "snapshot versions tank plan.txt",
        0,
        "the newest version first",
    );
    let lines: Vec<_> = text.lines().filter(|l| l.contains("day")).collect();
    assert!(
        lines[0].contains("tuesday  as it is today") && lines[1].ends_with("monday"),
        "{text}"
    );
    assert!(
        text.contains("sudo nerofs snapshot recover tank monday /plan.txt"),
        "{text}"
    );
    run("snapshot versions tank none.txt", 0, "No snapshot");
    run("snapshot files tank monday", 0, "plan.txt");
    run("snapshot files tank monday /none", 1, "no such folder");
    run(
        "snapshot files tank friday",
        1,
        "no snapshot with that name",
    );

    let text = run(
        "snapshot recover tank monday plan.txt",
        0,
        "1 files in 0 folders",
    );
    let line = text.lines().next().unwrap();
    let name = line.split_once(": /").unwrap().1;
    assert!(
        name.starts_with("plan (20") && name.ends_with(").txt"),
        "{line}"
    );
    let copy = c.find(name).unwrap();
    assert!(c.read_all(&copy) == old);
    assert!(c.read_all(&plan) == today);
    c.remove("plan.txt");
    run("snapshot recover tank monday /plan.txt", 0, ": /plan.txt\n");
    let back = c.find("plan.txt").unwrap();
    assert!(c.read_all(&back) == old);
    // The log outlives a secure erase, so the names of an encrypted dataset are not in it.
    wait_until("both in the log", || {
        s.output().matches("action=\"snapshot_recover\"").count() >= 4
    });
    assert!(!s.output().contains("plan"), "{}", s.output());

    for (line, needle) in [
        ("snapshot recover tank monday /", "name a file or folder"),
        (
            "snapshot recover tank monday /none",
            "no such file or folder",
        ),
        (
            "snapshot recover tank monday plan.txt --to /none",
            "no such folder",
        ),
        (
            "snapshot recover tank friday plan.txt",
            "no snapshot with that name",
        ),
    ] {
        run(line, 1, needle);
    }
    run(
        "snapshot recover tank monday ../plan.txt",
        2,
        "without . and ..",
    );
    let recover = "/v1/datasets/tank/snapshots/1/recover";
    let (status, text) = ask_admin(&lab, "POST", recover, r#"{"path":"/plan.txt"}"#);
    assert!(status == 404 && text.contains("no_such_snapshot"), "{text}");
    for bad in [r#"{"path":"/%zz"}"#, r#"{"path":"a/../b"}"#, r#"{}"#] {
        assert_eq!(ask_admin(&lab, "POST", recover, bad).0, 400, "{bad}");
    }
    let versions = "/v1/datasets/tank/versions";
    // The longest path, in letters that travel as three times their size.
    let long = vec!["%E6%97%A5".repeat(85); 16].join("/");
    let (status, text) = ask_admin(&lab, "GET", &format!("{versions}?path={long}"), "");
    assert_eq!(status, 200, "{text}");
    for bad in ["", "?path=a&path=b", "?path=a&limit=3", "?path=%2e%2e"] {
        let (status, text) = ask_admin(&lab, "GET", &format!("{versions}{bad}"), "");
        assert_eq!(status, 400, "{bad} {text}");
    }

    // Names of files are not for the page, nor in what it is told of the last work.
    let page = |method: &str, path: &str| ask_socket(&lab.path("view/view.sock"), method, path, "");
    let status = page("GET", "/v1/status").1;
    assert!(
        status.contains("snapshot_recover") || status.contains("last_job"),
        "{status}"
    );
    assert!(!status.contains("plan.txt"), "{status}");
    let job: serde_json::Value = {
        let body = status.find('{').map(|at| &status[at..]).unwrap();
        serde_json::from_str(body).unwrap()
    };
    let id = job["datasets"][0]["last_job"]["id"].as_str().unwrap();
    let (code, text) = page("GET", &format!("/v1/datasets/tank/jobs/{id}"));
    assert!(code == 200 && !text.contains("plan"), "{text}");
    assert_eq!(page("GET", &format!("{versions}?path=plan.txt")).0, 404);
    let folder = "/v1/datasets/tank/snapshots/1/folder?path=/";
    assert_eq!(page("GET", folder).0, 404);
    assert_eq!(page("POST", recover).0, 403);
    s.term();

    let s = lab.start(&config);
    let mut c = s.client();
    let back = c.find("plan.txt").unwrap();
    assert!(c.read_all(&back) == old);
    s.term();
}

/// Unmounts it at the end, also after a failed test.
struct SmallDisk(PathBuf);

impl SmallDisk {
    fn mount(at: PathBuf, size: &str) -> Self {
        std::fs::create_dir(&at).unwrap();
        let done = Command::new("mount")
            .args(["-t", "tmpfs", "-o", &format!("size={size},mode=0700")])
            .arg("nerofs-test")
            .arg(&at)
            .status();
        assert!(done.unwrap().success());
        Self(at)
    }
}

impl Drop for SmallDisk {
    fn drop(&mut self) {
        let _ = Command::new("umount").arg(&self.0).status();
    }
}

/// The disk of the metadata is full and snapshots hold what is on it, so that even deleting a file may be
/// refused. Deleting snapshots works then, and makes room.
#[test]
#[ignore = "needs root, to mount a small file system"]
fn on_a_full_metadata_disk_a_snapshot_can_be_deleted() {
    const NFS3ERR_NOSPC: u32 = 28;
    let lab = Lab::new();
    lab.keygen("kek");
    let disk = SmallDisk::mount(lab.path("small"), "48m");
    let config = lab.config(
        "",
        &[OBJECT, SEALED, "gc_interval_secs = 1\ngc_grace_secs = 0\n"].concat(),
        &[DISK, ADMIN].concat(),
    );
    let text = std::fs::read_to_string(&config).unwrap();
    let dir = |d: &Path| format!("metadata_dir = \"{}/m\"", d.display());
    let small = text.replace(&dir(lab.dir.path()), &dir(&disk.0));
    assert_ne!(small, text);
    std::fs::write(&config, small).unwrap();

    let s = lab.start(&config);
    let mut c = s.client();
    let (mut files, mut taken) = (Vec::new(), Vec::new());
    let refused = |c: &mut Client, files: &mut Vec<String>, many: usize| {
        for _ in 0..many {
            let name = format!("{:0200}", files.len());
            match c.make(&name, false).0 {
                OK => files.push(name),
                NFS3ERR_NOSPC => return true,
                other => panic!("status {other}"),
            }
        }
        false
    };
    // Each snapshot keeps the files that are deleted after it.
    let mut full = false;
    while !full {
        assert!(taken.len() < 100, "the disk is never full");
        full = refused(&mut c, &mut files, 2000);
        let name = format!("s{}", taken.len());
        let (code, text) = lab.nerofs(&format!("snapshot create tank {name}"));
        if code == Some(0) {
            taken.push(name);
        } else {
            assert!(
                full && text.contains("no room for a new snapshot"),
                "{text}"
            );
        }
        for name in files.drain(..) {
            let dir = c.parent(&name).0;
            let mut w = XdrWriter::new();
            w.opaque(&dir).string(name.as_bytes());
            match c.call(NFS, 12, &finish(&mut w)).0 {
                OK => {}
                NFS3ERR_NOSPC => {
                    full = true;
                    break;
                }
                other => panic!("status {other}"),
            }
        }
    }
    eprintln!("full with {} snapshots", taken.len());
    assert!(taken.len() > 1);
    wait_until("the alert names the command", || {
        lab.nerofs("status")
            .1
            .contains("sudo nerofs snapshot list tank")
    });
    // Also after a crash in this state.
    drop(c);
    s.kill();
    let s = lab.start(&config);
    let mut c = s.client();
    let (code, text) = lab.nerofs("snapshot list tank");
    assert!(code == Some(0) && text.contains("s0"), "{text}");
    // Another program takes the reserve too. Then nothing is deleted, and the dataset is not stopped.
    let mut other = std::fs::File::create(disk.0.join("other")).unwrap();
    while other.write_all(&[1; 4096]).is_ok() {}
    drop(other);
    for name in &taken {
        let (code, text) = lab.nerofs(&format!("snapshot delete tank {name} --confirm {name}"));
        assert!(
            code == Some(1) && text.contains("nothing was changed"),
            "{text}"
        );
    }
    let (_, text) = lab.nerofs("status");
    assert!(
        text.contains("works") && !text.contains("READ-ONLY"),
        "{text}"
    );
    std::fs::remove_file(disk.0.join("other")).unwrap();
    for (n, name) in taken.iter().enumerate() {
        let (code, text) = lab.nerofs(&format!("snapshot delete tank {name} --confirm {name}"));
        assert!(code == Some(0), "{name}: {text}");
        let mut round = 0;
        let mut room = || {
            round += 1;
            (0..200).all(|i| match c.make(&format!("n{n}-{round}-{i}"), false).0 {
                OK => true,
                NFS3ERR_NOSPC => false,
                other => panic!("status {other}"),
            })
        };
        let deadline = Instant::now() + Duration::from_secs(5);
        while Instant::now() < deadline {
            if room() {
                eprintln!("room after deleting {} snapshots", n + 1);
                assert!(!s.output().contains("read-only"), "the dataset failed");
                drop(c);
                s.term();
                return;
            }
            std::thread::sleep(Duration::from_millis(200));
        }
    }
    panic!("no room after all snapshots were deleted");
}

/// Off without its table. With it, the first run takes one, and a restart in the same hour none.
#[test]
fn snapshots_are_taken_only_when_the_configuration_says_so() {
    let lab = Lab::new();
    lab.keygen("kek");
    let (table, counts) = (
        "[dataset.snapshots]\n",
        "hourly = 24\ndaily = 30\nweekly = 0\nmonthly = 0\n",
    );
    let object = [OBJECT, SEALED].concat();
    let off = lab.config("", &object, DISK);
    let on = lab.config("", &[&object, table, counts].concat(), DISK);
    let paused = lab.config("", &[&object, NO_GC, table, counts].concat(), DISK);
    let mut tree = Tree::new();
    // The lines of the thread may come before the server is ready or after.
    let said = |s: &Serving<'_>, needle: &str| {
        let find = || {
            let log = lock(&s.log);
            log.iter().find(|l| l.contains(needle)).cloned()
        };
        wait_until(needle, || find().is_some());
        find().unwrap()
    };

    let s = lab.start(&off);
    small_work(&mut s.client(), &mut tree);
    assert!(!s.output().contains("snapshot"), "{}", s.output());
    s.term();

    let s = lab.start(&on);
    let line = said(&s, "snapshots are taken by schedule");
    assert!(
        line.contains("by_the_schedule=0") && line.contains("not_needed=0"),
        "{line}"
    );
    let line = said(&s, "snapshot taken");
    assert!(line.contains("name=auto-"), "{line}");
    let mut c = s.client();
    let late = c.create("late");
    c.write(&late, 0, b"after the snapshot", true);
    s.kill();

    // As after a restored backup.
    let s = lab.start(&paused);
    let line = said(&s, "snapshots are taken by schedule");
    assert!(line.contains("by_the_schedule=1"), "{line}");
    said(&s, "no snapshot is removed");
    let mut c = s.client();
    let late = c.find("late").unwrap();
    assert_eq!(c.read_all(&late), b"after the snapshot");
    c.remove("late");
    verify(&mut c, &tree);
    s.term();

    // Without the table the ones that exist stay.
    let s = lab.start(&off);
    assert!(!s.output().contains("snapshot"), "{}", s.output());
    s.term();
    let s = lab.start(&on);
    let line = said(&s, "snapshots are taken by schedule");
    assert!(!line.contains("by_the_schedule=0"), "{line}");
    s.term();

    let check = |config: &Path| lab.run(&["check", "--config", config.to_str().unwrap()]);
    let (code, text) = check(&paused);
    assert!(
        code == Some(0) && text.contains("none is removed"),
        "{text}"
    );
    let (code, text) = check(&on);
    assert!(
        code == Some(0) && !text.contains("none is removed"),
        "{text}"
    );
    lab.refused(
        &lab.config("", &[table, counts].concat(), ""),
        "needs mode = \"object\"",
    );
}

/// The metadata file is there before the id. Without an id only an empty one is that of a first start.
#[test]
fn a_dataset_without_an_id_starts_only_if_it_is_empty() {
    let lab = Lab::new();
    let config = lab.config("", &[OBJECT, PLAIN, NO_GC].concat(), "");
    std::fs::create_dir(lab.path("m")).unwrap();
    std::fs::set_permissions(lab.path("m"), PermissionsExt::from_mode(0o700)).unwrap();
    // Something in the way stops the first start before the id.
    std::fs::create_dir(lab.path("m/first-start")).unwrap();
    refused(&lab, &config);
    std::fs::remove_dir(lab.path("m/first-start")).unwrap();
    assert!(lab.path("m/metadata.redb").exists() && !lab.path("m/dataset-id").exists());

    let mut tree = Tree::new();
    let s = lab.start(&config);
    small_work(&mut s.client(), &mut tree);
    s.term();

    for f in ["m/dataset-id", "j", "d"] {
        std::fs::rename(lab.path(f), lab.path("away").with_extension(&f[..1])).unwrap();
    }
    for needle in ["is its disk mounted?", "dataset-id is missing"] {
        let out = refused(&lab, &config);
        assert!(out.contains(needle), "{out}");
        // This mark alone would do. It is only written if the disk has room.
        let _ = std::fs::remove_file(lab.path("m/data-dir-marked"));
        assert!(!lab.path("j").exists() && !lab.path("d").exists());
    }
    for f in ["m/dataset-id", "j", "d"] {
        std::fs::rename(lab.path("away").with_extension(&f[..1]), lab.path(f)).unwrap();
    }
    let s = lab.start(&config);
    verify(&mut s.client(), &tree);
    s.term();
}

/// Without encryption nothing but the id ties a dataset to its objects in the store.
#[test]
fn a_dataset_of_which_only_the_id_is_left_does_not_start_as_a_new_one() {
    let lab = Lab::new();
    let config = lab.config("", &[OBJECT, PLAIN, NO_GC].concat(), "");
    lab.start(&config).term();
    copy_dir(&lab.path("m/dataset-id"), &lab.path("saved-id"));
    empty_dirs(&lab);
    copy_dir(&lab.path("saved-id"), &lab.path("m/dataset-id"));
    for _ in 0..2 {
        assert!(refused(&lab, &config).contains("restore"));
    }
}

#[test]
fn an_object_dataset_does_not_start_on_an_empty_mount_point() {
    let lab = Lab::new();
    lab.keygen("kek");
    let config = lab.config("", &[OBJECT, SEALED, NO_GC].concat(), DISK);
    let mut tree = Tree::new();
    let s = lab.start(&config);
    small_work(&mut s.client(), &mut tree);
    s.term();
    // The mark is only written if the disk has room, and a restore can leave it out.
    std::fs::remove_file(lab.path("m/data-dir-marked")).unwrap();
    std::fs::rename(lab.path("d"), lab.path("disk")).unwrap();
    std::fs::create_dir(lab.path("d")).unwrap();
    std::fs::set_permissions(lab.path("d"), PermissionsExt::from_mode(0o700)).unwrap();
    for _ in 0..2 {
        assert!(refused(&lab, &config).contains("is its disk mounted?"));
    }
    std::fs::remove_dir(lab.path("d")).unwrap();
    std::fs::rename(lab.path("disk"), lab.path("d")).unwrap();
    let s = lab.start(&config);
    verify(&mut s.client(), &tree);
    s.term();
}

/// A backup is checked beside its original, with the same configuration: that must neither ask for the
/// bucket nor count what only the bucket has.
#[test]
fn verify_copy_does_without_the_store() {
    let lab = Lab::new();
    lab.keygen("kek");
    let s3 = S3::start();
    let dataset = [
        OBJECT,
        SEALED,
        "s3 = \"far\"\ndrain_interval_secs = 1\n",
        NO_GC,
    ]
    .concat();
    let config = lab.config("", &dataset, &[DISK, &s3.table(&lab, "vault")].concat());
    let mut tree = Tree::new();
    let mut s = lab.start(&config);
    small_work(&mut s.client(), &mut tree);
    s.wait_for("S3 copy is up to date");
    s.term();

    // For a copy the configuration has nothing that serves.
    let text = std::fs::read_to_string(&config).unwrap();
    let from = text.find("[[export]]").unwrap();
    let to = from + text[from..].find("[[key_holder]]").unwrap();
    let offline = lab.path("offline.toml");
    std::fs::write(&offline, [&text[..from], &text[to..]].concat()).unwrap();
    let verify_copy = || lab.run(&["verify-copy", "--config", offline.to_str().unwrap()]);

    std::fs::remove_file(lab.path("s3.cred")).unwrap();
    let before = lock(&s3.bucket.objects).clone();
    let requests = lock(&s3.bucket.answers).clone();
    let (code, out) = verify_copy();
    assert_eq!(code, Some(0), "{out}");
    assert!(out.contains(" 0 damaged"), "{out}");

    for entry in std::fs::read_dir(lab.path("d")).unwrap() {
        let path = entry.unwrap().path();
        if path.extension().is_some_and(|e| e == "nfpk") {
            std::fs::remove_file(path).unwrap();
        }
    }
    let (code, out) = verify_copy();
    assert_eq!(code, Some(1), "{out}");
    assert!(out.contains("damaged: "), "{out}");
    assert!(*lock(&s3.bucket.objects) == before);
    assert_eq!(*lock(&s3.bucket.answers), requests);
}

/// Only the journal and the metadata are missing: a new, empty dataset would hide the files.
#[test]
fn a_partly_restored_native_dataset_is_refused() {
    let lab = Lab::new();
    let config = lab.config("", "", "");
    let mut tree = Tree::new();
    let s = lab.start(&config);
    small_work(&mut s.client(), &mut tree);
    s.term();
    for d in ["j", "m", "d"] {
        copy_dir(&lab.path(d), &lab.path(&format!("backup-{d}")));
    }
    for keep in ["d", "m/dataset-id"] {
        empty_dirs(&lab);
        let _ = std::fs::remove_dir_all(lab.path(keep));
        copy_dir(&lab.path(&format!("backup-{keep}")), &lab.path(keep));
        if keep != "d" {
            // The mark of the data directory says that the dataset was in use.
            let mark = "m/data-dir-marked";
            copy_dir(&lab.path(&format!("backup-{mark}")), &lab.path(mark));
        }
        for _ in 0..2 {
            let out = refused(&lab, &config);
            eprintln!("{keep}: {}", out.lines().last().unwrap());
        }
    }
    restore_backup(&lab);
    let s = lab.start(&config);
    verify(&mut s.client(), &tree);
    s.term();
}

/// Uploading readable data needs a word of its own in the configuration, and works with it.
#[test]
fn readable_data_is_uploaded_only_with_the_opt_in() {
    let lab = Lab::new();
    let s3 = S3::start();
    let dataset = [
        OBJECT,
        PLAIN,
        "s3 = \"far\"\ndrain_interval_secs = 1\n",
        NO_GC,
    ]
    .concat();
    let table = s3.table(&lab, "vault");
    lab.refused(&lab.config("", &dataset, &table), "allow_unencrypted_s3");
    assert_eq!(s3.bucket.count(), 0);
    let allowed = [&dataset, "allow_unencrypted_s3 = true\n"].concat();
    let mut tree = Tree::new();
    let mut s = lab.start(&lab.config("", &allowed, &table));
    let warning = "whoever can read the bucket can read its files";
    assert!(s.output().contains(warning), "{}", s.output());
    small_work(&mut s.client(), &mut tree);
    s.wait_for("S3 copy is up to date");
    verify(&mut s.client(), &tree);
    s.term();
    assert!(s3.bucket.count() > 0);
}

/// Someone emptied the bucket. The next collection notices it, uploads the data again and says so.
#[test]
fn objects_lost_in_the_store_are_uploaded_again() {
    let lab = Lab::new();
    lab.keygen("kek");
    let s3 = S3::start();
    let tables = [DISK, &s3.table(&lab, "vault")].concat();
    let far = "s3 = \"far\"\ndrain_interval_secs = 1\ngc_interval_secs = 1\ngc_grace_secs = 0\n";
    let config = lab.config("", &[OBJECT, SEALED, far].concat(), &tables);
    let mut tree = Tree::new();
    let mut s = lab.start(&config);
    small_work(&mut s.client(), &mut tree);
    s.wait_for("S3 copy is up to date");
    lock(&s3.bucket.objects).clear();
    s.wait_for("what they held was uploaded again");
    s.term();
    // The bucket alone has everything.
    for pack in std::fs::read_dir(lab.path("d")).unwrap() {
        let pack = pack.unwrap().path();
        if pack.is_dir() {
            std::fs::remove_dir_all(&pack).unwrap();
            std::fs::create_dir(&pack).unwrap();
            std::fs::set_permissions(&pack, PermissionsExt::from_mode(0o700)).unwrap();
        }
    }
    let s = lab.start(&config);
    verify(&mut s.client(), &tree);
    s.term();
}

/// Offline commands work on datasets that exist. A mistyped path must not become a new dataset with
/// a new key.
#[test]
fn offline_commands_create_nothing() {
    let lab = Lab::new();
    lab.keygen("kek");
    for (tag, dataset, tables) in [
        ("n", String::new(), ""),
        ("o", [OBJECT, SEALED].concat(), DISK),
    ] {
        let config = lab.config(tag, &dataset, tables);
        let path = config.to_str().unwrap();
        let switch = [
            "switch-profile",
            "--config",
            path,
            "--dataset",
            "tank",
            "--to",
            "mixed",
        ];
        let (code, text) = lab.run(&switch);
        assert_eq!(code, Some(1), "{text}");
        assert!(!lab.path(&format!("{tag}m")).exists(), "{text}");
        // Its directories are there, but it never started.
        lab.start(&config).term();
        for file in ["dataset-id", "metadata.redb"] {
            assert!(lab.path(&format!("{tag}m/{file}")).exists());
        }
        std::fs::remove_file(lab.path(&format!("{tag}m/metadata.redb"))).unwrap();
        let before = lab.dataset_files(tag);
        let (code, text) = lab.run(&switch);
        assert_eq!(code, Some(1), "{text}");
        assert_same_files(&before, &lab.dataset_files(tag));
    }
}

/// A store with a certificate from another CA is not "down": waiting does not help, and the log must
/// say what to do. With `ca_file`, only that CA counts, not those of the system.
#[test]
fn a_store_with_an_untrusted_certificate_is_named_as_such() {
    let lab = Lab::new();
    lab.keygen("kek");
    let openssl = |args: &str| {
        let out = Command::new("openssl")
            .args(args.split_whitespace())
            .current_dir(lab.dir.path())
            .output();
        let out = out.expect("this test needs the openssl command");
        assert!(
            out.status.success(),
            "{}",
            String::from_utf8_lossy(&out.stderr)
        );
    };
    let new = "-newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes";
    for name in ["good", "other"] {
        openssl(&format!(
            "req -x509 {new} -days 3650 -subj /CN={name} -keyout {name}.key -out {name}.pem"
        ));
        // Whatever the umask: a CA file that the group can write to is refused.
        let pem = lab.path(&format!("{name}.pem"));
        std::fs::set_permissions(pem, PermissionsExt::from_mode(0o644)).unwrap();
    }
    openssl(&format!(
        "req -new {new} -subj /CN=store -keyout leaf.key -out leaf.csr"
    ));
    std::fs::write(lab.path("ext"), "subjectAltName = IP:127.0.0.1\n").unwrap();
    openssl(
        "x509 -req -in leaf.csr -CA good.pem -CAkey good.key -set_serial 2 -days 3650 -extfile ext -out leaf.pem",
    );
    lab.secret_file(
        "s3.cred",
        &format!("access_key_id = LABKEYID\nsecret_access_key = {S3_SECRET}\n"),
        S3_SECRET,
    );
    const REFUSED: &str = "the certificate of the store is not accepted";
    // The CA of the store is one of the system's.
    for (tag, ca, trusted) in [("a", "", true), ("b", "good", true), ("c", "other", false)] {
        // One each: it serves one connection at a time.
        let mut store = Command::new("openssl")
            .args(["s_server", "-www", "-cert", "leaf.pem", "-key"])
            .args(["leaf.key", "-accept", "127.0.0.1:0"])
            .current_dir(lab.dir.path())
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .spawn()
            .unwrap();
        // It names its port only then.
        let mut said = BufReader::new(store.stdout.take().unwrap()).lines();
        let address = said.find_map(|line| Some(line.unwrap().strip_prefix("ACCEPT ")?.to_owned()));
        let address = address.expect("it listens");
        let ca = match ca {
            "" => String::new(),
            name => format!("ca_file = \"@/{name}.pem\"\n"),
        };
        let table = format!(
            "{DISK}[[s3]]\nname = \"far\"\nendpoint = \"https://{address}\"\nbucket = \"b\"\n\
             credentials_file = \"@/s3.cred\"\nrequest_timeout_secs = 5\n{ca}"
        );
        let far = "s3 = \"far\"\ndrain_interval_secs = 1\n";
        let config = lab.config(tag, &[OBJECT, SEALED, far, NO_GC].concat(), &table);
        let mut s = lab.spawn_with(&config, |c| {
            c.env("SSL_CERT_FILE", lab.path("good.pem"))
                .env_remove("SSL_CERT_DIR");
        });
        s.wait_for("nerofs-server ready");
        small_work(&mut s.client(), &mut Tree::new());
        let line = s.wait_for("will retry");
        assert_eq!(line.contains(REFUSED), !trusted, "{tag}: {line}");
        s.term();
        store.kill().unwrap();
        store.wait().unwrap();
    }
}

/// Runs `nerofs-backup`.
fn backup_tool(args: &[&str]) -> (Option<i32>, String) {
    let tool = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../packaging/nerofs-backup.py");
    let out = Command::new("python3").arg(&tool).args(args).output();
    let out = out.unwrap();
    let text = String::from_utf8([out.stdout, out.stderr].concat()).unwrap();
    (out.status.code(), text)
}

/// The real tool: a dataset in object mode comes back with its old versions, and a backup without one of
/// them does not pass its drill.
#[test]
fn a_backup_has_the_old_versions_too() {
    if rustix::process::geteuid().is_root() {
        eprintln!("SKIPPED: the drill wants another user for the server than root");
        return;
    }
    let lab = Lab::new();
    let config = lab.config("", &[OBJECT, PLAIN].concat(), ADMIN);
    let s = lab.start(&config);
    let mut c = s.client();
    let plan = c.create("plan");
    let old = noise(1, 300_000);
    c.write(&plan, 0, &old, true);
    let (code, out) = lab.nerofs("snapshot create tank monday");
    assert_eq!(code, Some(0), "{out}");
    let packs = || -> Vec<PathBuf> {
        let all = std::fs::read_dir(lab.path("d")).unwrap();
        let mut packs: Vec<_> = all.map(|e| e.unwrap().path()).collect();
        packs.retain(|p| p.extension().is_some_and(|e| e == "nfpk"));
        packs
    };
    let of_monday = packs();
    assert!(!of_monday.is_empty());
    let new = noise(2, 300_000);
    c.write(&plan, 0, &new, true);
    s.term();

    let run = backup_tool;
    let backup = |name: &str| {
        std::fs::create_dir(lab.path(name)).unwrap();
        let (to, config) = (lab.path(name), config.to_str().unwrap());
        let server = env!("CARGO_BIN_EXE_nerofs-server");
        let work = lab.dir.path().to_str().unwrap();
        let line = ["create", "--to", to.to_str().unwrap(), "--config", config];
        run(&[
            &line[..],
            &["--drill", "--server", server, "--workdir", work],
        ]
        .concat())
    };
    let (code, out) = backup("good");
    assert_eq!(code, Some(0), "{out}");
    assert!(out.contains("1 files and 1 snapshots checked"), "{out}");

    for pack in &of_monday {
        std::fs::remove_file(pack).unwrap();
    }
    let (code, out) = backup("bad");
    assert_eq!(code, Some(1), "{out}");
    assert!(out.contains("snapshot monday"), "{out}");

    empty_dirs(&lab);
    // The lock file stays beside the backup, and comes first on some disks.
    let mut from = std::fs::read_dir(lab.path("good")).unwrap();
    let from = from.find_map(|e| Some(e.unwrap().path()).filter(|p| p.is_dir()));
    let from = from.unwrap();
    let config_path = config.to_str().unwrap();
    let from = from.to_str().unwrap();
    let (code, out) = run(&["restore", "--from", from, "--config", config_path]);
    assert_eq!(code, Some(0), "{out}");
    let s = lab.start(&config);
    let mut c = s.client();
    let plan = c.find("plan").unwrap();
    assert!(c.read_all(&plan) == new);
    let (code, out) = lab.nerofs("snapshot recover tank monday /plan");
    assert_eq!(code, Some(0), "{out}");
    let name = out.lines().next().unwrap().split_once(": /").unwrap().1;
    let copy = c.find(name).unwrap();
    assert!(c.read_all(&copy) == old);
    s.term();
}
