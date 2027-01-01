// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Mohamed-DN and NeroFS contributors
// Additional permission under AGPL-3.0 section 7: NeroFS Plugin Exception 1.0 (LICENSE-EXCEPTION.md)

//! The admin channel and the `nerofs` command (`plan/phase-3/WP-3A.2.md` §8): the real programs on a
//! real dataset, and the channel alone with a dataset that can be made to hang.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    reason = "test helpers; a failure is a failed test"
)]

use std::io::{BufRead, BufReader, Read, Write};
use std::os::unix::fs::PermissionsExt;
use std::os::unix::net::UnixStream;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Output, Stdio};
use std::sync::mpsc;
use std::sync::{Arc, Condvar, Mutex};
use std::time::{Duration, Instant};

use nerofs_api::{BackupImage, Job, JobState, Status};
use nerofs_core::config::Config;
use nerofs_core::id::{DatasetId, InodeId};
use nerofs_core::principal::{AccessFlags, AccessMask, Principal};
use nerofs_core::time::Timestamp;
use nerofs_core::{Error, ErrorKind, Result};
use nerofs_metadata::schema::SemanticProfile;
use nerofs_metadata::schema::{QuotaLimits, QuotaSubject, QuotaUsage};
use nerofs_metadata::snapshot::HoldMode;
use nerofs_server::{
    AdminChannel, AdminDataset, FolderNow, NfsStack, ScheduleNow, ScrubView, SnapshotSample,
    SnapshotsNow,
};
use nerofs_vfs::vfs::{
    FolderCompared, FolderStory, FoundList, InBin, PathVersion, Person, QuotaMismatch, QuotaStatus,
    RecoverRequest, Recovered, SnapshotOrigin, SnapshotRecord, SnapshotSchedule, SnapshotState,
};
use nerofs_vfs::{Attr, FailureCause, StatFs};
use serde_json::{Value, json};

/// A directory that only its owner can write to, whatever the umask: the server refuses others.
fn private_dir() -> tempfile::TempDir {
    tempfile::Builder::new()
        .permissions(std::fs::Permissions::from_mode(0o700))
        .tempdir()
        .unwrap()
}

fn config_text(root: &Path) -> String {
    let r = root.display();
    format!(
        "config_version = 2\n[admin]\nsocket = \"{r}/admin.sock\"\n\
         [[dataset]]\nname = \"main\"\njournal_dir = \"{r}/j\"\nmetadata_dir = \"{r}/m\"\ndata_dir = \"{r}/d\"\nroot_mode = \"0777\"\n"
    )
}

/// A running `nerofs-server` and its log.
struct Server {
    child: Child,
    log: Arc<Mutex<Vec<String>>>,
    socket: PathBuf,
}

impl Server {
    fn start(root: &Path) -> Self {
        Self::start_limited(root, "unlimited")
    }

    /// No file can grow beyond `max_file_kib`: a write fails instead (SIGXFSZ is ignored).
    fn start_limited(root: &Path, max_file_kib: &str) -> Self {
        Self::start_with(root, max_file_kib, "")
    }

    /// With a view at `view`.
    fn start_with_view(root: &Path, view: &Path, more_config: &str) -> Self {
        let socket = format!("[admin]\nview_socket = \"{}\"\n", view.display());
        let text = config_text(root).replacen("[admin]\n", &socket, 1) + more_config;
        Self::start_text(root, "unlimited", &text)
    }

    fn start_with(root: &Path, max_file_kib: &str, more_config: &str) -> Self {
        Self::start_text(root, max_file_kib, &(config_text(root) + more_config))
    }

    fn start_text(root: &Path, max_file_kib: &str, text: &str) -> Self {
        let config = root.join("nerofs.toml");
        std::fs::write(&config, text).unwrap();
        let mut child = Command::new("bash")
            .arg("-c")
            .arg(format!(
                "trap '' XFSZ; ulimit -f {max_file_kib}; exec \"$0\" serve --config \"$1\""
            ))
            .arg(env!("CARGO_BIN_EXE_nerofs-server"))
            .arg(&config)
            .env("STATE_DIRECTORY", root.join("own"))
            .stdout(Stdio::null())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        let stderr = child.stderr.take().unwrap();
        let log = Arc::new(Mutex::new(Vec::new()));
        let (ready, is_ready) = mpsc::channel();
        let lines = Arc::clone(&log);
        std::thread::spawn(move || {
            for line in BufReader::new(stderr).lines().map_while(|l| l.ok()) {
                if line.contains("nerofs-server ready") {
                    let _ = ready.send(());
                }
                lines.lock().unwrap().push(line);
            }
        });
        let server = Self {
            child,
            log,
            socket: root.join("admin.sock"),
        };
        is_ready
            .recv_timeout(Duration::from_secs(20))
            .unwrap_or_else(|_| panic!("not ready: {:?}", server.log.lock().unwrap()));
        server
    }

    fn nerofs(&self, line: &str) -> Output {
        nerofs(&self.socket, line)
    }

    /// Standard output of a command that must end with `exit`.
    fn run(&self, line: &str, exit: i32) -> String {
        let out = self.nerofs(line);
        let stdout = String::from_utf8(out.stdout).unwrap();
        let stderr = String::from_utf8(out.stderr).unwrap();
        assert_eq!(out.status.code(), Some(exit), "{line}: {stdout}{stderr}");
        if stdout.is_empty() { stderr } else { stdout }
    }

    fn json(&self, line: &str, exit: i32) -> Value {
        serde_json::from_str(&self.run(&format!("{line} --output json"), exit)).unwrap()
    }

    /// The audit lines with `needle`. The answer to a command can be here before the last line
    /// of the log, so it waits a while for as many as there should be; more than that are returned too.
    fn audit(&self, needle: &str, expected: usize) -> Vec<String> {
        let end = Instant::now() + Duration::from_secs(10);
        loop {
            let found: Vec<String> = self
                .log
                .lock()
                .unwrap()
                .iter()
                .filter(|l| l.contains(" audit") && l.contains(needle))
                .cloned()
                .collect();
            if found.len() >= expected || Instant::now() > end {
                return found;
            }
            std::thread::sleep(Duration::from_millis(20));
        }
    }

    fn stop(mut self) -> i32 {
        let pid = self.child.id().to_string();
        assert!(Command::new("kill").arg(pid).status().unwrap().success());
        let end = Instant::now() + Duration::from_secs(20);
        loop {
            if let Some(status) = self.child.try_wait().unwrap() {
                return status.code().unwrap_or(-1);
            }
            assert!(Instant::now() < end, "the server did not stop");
            std::thread::sleep(Duration::from_millis(20));
        }
    }
}

impl Drop for Server {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

fn nerofs(socket: &Path, line: &str) -> Output {
    Command::new(env!("CARGO_BIN_EXE_nerofs"))
        .args(line.split_whitespace())
        .arg("--socket")
        .arg(socket)
        .stdin(Stdio::null())
        .output()
        .unwrap()
}

/// Sends raw bytes and returns the status code and the body.
fn raw(socket: &Path, request: &str) -> (u16, String) {
    let mut stream = UnixStream::connect(socket).unwrap();
    stream
        .set_read_timeout(Some(Duration::from_secs(20)))
        .unwrap();
    stream.write_all(request.as_bytes()).unwrap();
    let mut answer = String::new();
    stream.read_to_string(&mut answer).unwrap();
    let status = answer.split(' ').nth(1).map_or(0, |s| s.parse().unwrap());
    let body = answer.split_once("\r\n\r\n").map_or("", |(_, b)| b);
    (status, body.to_owned())
}

fn call(socket: &Path, method: &str, path: &str, body: &str) -> (u16, Value) {
    let request = format!(
        "{method} {path} HTTP/1.1\r\nHost: localhost\r\nContent-Length: {}\r\n\r\n{body}",
        body.len()
    );
    let (status, body) = raw(socket, &request);
    (status, serde_json::from_str(&body).unwrap())
}

#[test]
fn quotas_from_the_command_line_survive_a_restart() {
    let dir = private_dir();
    let server = Server::start(dir.path());

    let text = server.run("status", 0);
    assert!(
        text.contains("Dataset main") && text.contains("works"),
        "{text}"
    );
    assert!(text.contains("free of"), "{text}");
    // Limits need counting, and nobody can be asked here.
    assert!(
        server
            .run("quota list main", 1)
            .contains("nerofs quota on main")
    );
    assert!(
        server
            .run("quota check main", 1)
            .contains("nerofs quota on main")
    );
    assert!(server.run("quota on main", 2).contains("--yes"));

    assert!(
        server
            .run("quota on main --yes", 0)
            .contains("Quotas are on")
    );
    assert!(server.run("quota on main", 0).contains("already on"));
    let set = server.run("quota set main --user 1000 --space 5GiB", 0);
    assert!(set.contains("5.0 GiB"), "{set}");
    let undo = "quota set main --user 1000 --space none";
    assert!(
        set.contains(&format!("To undo: sudo nerofs {undo}")),
        "{set}"
    );
    // What is left out stays.
    let changed = server.json("quota set main --user 1000 --files 7", 0);
    assert_eq!(changed["before"]["files_limit"], Value::Null);
    assert_eq!(changed["after"]["files_limit"], 7);
    assert_eq!(changed["after"]["space_limit"], "5368709120");
    assert!(
        server
            .run("quota set main --user 0 --files 7", 1)
            .contains("root")
    );
    assert!(
        server
            .run("quota off main", 1)
            .contains("remove every quota limit")
    );
    assert!(server.run("quota check main", 0).contains("are correct"));
    assert!(
        server
            .run("quota repair main --yes", 0)
            .contains("Counted again")
    );

    let status = server.run("status", 0);
    assert!(status.contains("correcting the quota numbers"), "{status}");

    // Two lines for each change, with the caller, what and the values.
    let started = server.audit("quota_set", 4);
    assert_eq!(started.len(), 4, "{started:?}");
    let first = &started[0];
    let uid = format!("uid={}", rustix_uid());
    for part in [
        "admin_started",
        &uid,
        "user-1000",
        "bytes none",
        "5368709120",
    ] {
        assert!(first.contains(part), "{part} not in {first}");
    }
    for part in ["admin_done", &uid, "user-1000", "5368709120"] {
        assert!(started[1].contains(part), "{part} not in {}", started[1]);
    }
    assert_eq!(server.stop(), 0);
    assert!(!dir.path().join("admin.sock").exists());

    let server = Server::start(dir.path());
    let kept = server.json("quota show main --user 1000", 0);
    assert_eq!(kept["files_limit"], 7);
    server.run(undo, 0);
    server.run("quota set main --user 1000 --files none", 0);
    assert!(server.run("quota off main", 0).contains("are off"));
    assert!(server.run("quota off main", 0).contains("already off"));
    assert_eq!(
        server.json("status main", 0)["datasets"][0]["quota_accounting"],
        false
    );
    assert_eq!(server.stop(), 0);
}

fn rustix_uid() -> u32 {
    use std::os::unix::fs::MetadataExt;
    std::fs::metadata("/proc/self").unwrap().uid()
}

#[test]
fn a_dataset_that_stopped_says_why_and_what_to_do() {
    let dir = private_dir();
    // Enough for the start; then the journal cannot grow.
    let server = Server::start_limited(dir.path(), "2048");
    server.run("quota on main --yes", 0);
    let mut last = String::new();
    // Each change adds to the journal until it hits the limit.
    for i in 1..40_000_u32 {
        let (status, body) = call(
            &server.socket,
            "PATCH",
            &format!("/v1/datasets/main/quotas/user-{i}"),
            "{\"files_limit\": 1}",
        );
        if status != 200 {
            last = body.to_string();
            break;
        }
    }
    assert!(!last.is_empty(), "the journal never failed");
    let text = server.run("status", 4);
    assert!(
        text.contains("READ-ONLY") && text.contains("What to do"),
        "{text}"
    );
    assert!(text.contains("systemctl restart nerofs"), "{text}");
    let refused = server.json("quota set main --user 5 --files 9", 1);
    assert_eq!(refused["error"]["code"], "dataset_read_only");
    // Looking still works.
    assert_eq!(server.json("quota show main --user 1", 0)["files_limit"], 1);
}

#[test]
fn a_dataset_that_did_not_open_is_shown_with_the_reason() {
    let dir = private_dir();
    let r = dir.path().display();
    std::fs::write(dir.path().join("file"), "x").unwrap();
    // Its journal directory is a file.
    let broken = format!(
        "[[dataset]]\nname = \"broken\"\njournal_dir = \"{r}/file\"\nmetadata_dir = \"{r}/bm\"\ndata_dir = \"{r}/bd\"\n"
    );
    let server = Server::start_with(dir.path(), "unlimited", &broken);
    let text = server.run("status", 4);
    for part in ["works", "Dataset broken", "NOT OPEN", "5.6"] {
        assert!(text.contains(part), "{part} not in {text}");
    }
    let all = server.json("status broken", 4);
    assert_eq!(all["datasets"][0]["state"], "not_open");
    assert_eq!(all["datasets"][0]["id"], Value::Null);
    // The first look for alerts may still be under way.
    let codes = || server.json("status broken", 4)["datasets"][0]["alerts"][0]["code"].clone();
    let found = (0..200).any(|_| {
        std::thread::sleep(Duration::from_millis(20));
        codes() == "dataset-closed"
    });
    assert!(found, "{}", codes());
    let refused = server.json("quota list broken", 1);
    assert_eq!(refused["error"]["code"], "dataset_not_open");
    server.run("status main", 0);
    assert_eq!(server.stop(), 0);
}

/// The whole way of the alerts to NeroNet, with a small node.
#[test]
fn alerts_go_to_neronet_when_somebody_turns_it_on() {
    let dir = private_dir();
    let server = Server::start(dir.path());
    let text = server.run("alerts neronet", 0);
    assert!(text.contains("do not go to NeroNet"), "{text}");

    // Nobody there yet: it is on, and says what is missing.
    let socket = dir.path().join("node.sock");
    let on = format!("alerts neronet on --node-socket {}", socket.display());
    let text = server.run(&on, 4);
    assert!(text.contains("no NeroNet node listens"), "{text}");
    let relative = server.run("alerts neronet on --node-socket node.sock", 1);
    assert!(relative.contains("must begin with /"), "{relative}");

    let node = std::os::unix::net::UnixListener::bind(&socket).unwrap();
    let (lists, received) = mpsc::channel();
    std::thread::spawn(move || {
        for stream in node.incoming() {
            let mut stream = stream.unwrap();
            let mut line = String::new();
            BufReader::new(&stream).read_line(&mut line).unwrap();
            let _ = stream.write_all(b"{\"taken\":true}\n");
            if lists.send(line).is_err() {
                return;
            }
        }
    });
    let text = server.run("alerts neronet on", 0);
    assert!(text.contains("It took the last list"), "{text}");
    let line = received.recv_timeout(Duration::from_secs(20)).unwrap();
    let list: Value = serde_json::from_str(&line).unwrap();
    let state = server.json("alerts neronet", 0);
    assert_eq!(state["socket"], socket.to_str().unwrap());
    assert_eq!(state["datasets"][0]["name"], "main");
    assert_eq!(list["server"], state["server"]);
    assert!(list["open"].is_array() && list["at"].as_i64() > Some(0));
    let root = dir.path().to_str().unwrap();
    assert!(!line.contains("main") && !line.contains(root), "{line}");
    assert_eq!(server.audit("alerts_neronet", 6).len(), 6);

    let text = server.run("alerts neronet off", 0);
    assert!(text.contains("was told that no more come"), "{text}");
    let end = received
        .iter()
        .take_while(|l| !l.contains("\"ends\""))
        .count();
    assert!(end < 100);
    server.run("alerts neronet on", 0);
    let (status, _) = call(
        &server.socket,
        "PUT",
        "/v1/alerts/neronet",
        "{\"enabled\":false,\"socket\":\"/x\"}",
    );
    assert_eq!(status, 400);
    assert_eq!(server.stop(), 0);
    let last = received.try_iter().last().unwrap();
    assert!(last.contains("\"ends\":\"stopped\""), "{last}");
}

#[test]
fn without_a_server_the_command_says_what_to_check() {
    let dir = private_dir();
    let socket = dir.path().join("admin.sock");
    let out = nerofs(&socket, "status");
    assert_eq!(out.status.code(), Some(3));
    let text = String::from_utf8(out.stderr).unwrap();
    assert!(
        text.contains("systemctl status nerofs") && text.contains("[admin]"),
        "{text}"
    );
    let out = nerofs(&socket, "status --output json");
    let body: Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(body["error"]["code"], "unreachable");
    let out = nerofs(&socket, "erase main");
    assert_eq!(out.status.code(), Some(1));
    assert!(
        String::from_utf8(out.stderr)
            .unwrap()
            .contains("no command yet")
    );
}

#[test]
fn another_user_gets_nothing() {
    // Only root can become somebody else. CI does the same check in packaging/test/package-test.sh.
    if rustix_uid() != 0 {
        eprintln!("skipped: needs root");
        return;
    }
    let dir = private_dir();
    let server = Server::start(dir.path());
    let as_nobody = |socket: &Path| {
        let script = "import socket,sys\ns=socket.socket(socket.AF_UNIX)\ns.connect(sys.argv[1])\n\
             s.sendall(b'PUT /v1/datasets/main/quota-accounting HTTP/1.1\\r\\nHost: x\\r\\nContent-Length: 16\\r\\n\\r\\n{\"enabled\":true}')\n\
             print(s.recv(65536).decode())";
        let out = Command::new("setpriv")
            .args([
                "--reuid=65534",
                "--regid=65534",
                "--clear-groups",
                "python3",
                "-Ic",
            ])
            .arg(script)
            .arg(socket)
            .output()
            .unwrap();
        String::from_utf8_lossy(&out.stdout).into_owned() + &String::from_utf8_lossy(&out.stderr)
    };
    // The file system refuses first.
    assert!(as_nobody(&server.socket).contains("PermissionError"));
    // With that protection taken away, the server itself refuses.
    let open = |path: &Path| {
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o777)).unwrap();
    };
    open(dir.path());
    open(&server.socket);
    let answer = as_nobody(&server.socket);
    assert!(
        answer.contains("403") && answer.contains("\"forbidden\""),
        "{answer}"
    );
    assert!(!answer.contains("main"), "{answer}");
    assert_eq!(
        server.json("status", 0)["datasets"][0]["quota_accounting"],
        false
    );
    assert!(server.audit("admin_refused", 1)[0].contains("uid=65534"));
}

/// A caller that keeps breaking the rules changes nothing for the shares: an NFS listener goes on
/// answering.
#[test]
fn hostile_callers_do_not_disturb_the_shares() {
    let dir = private_dir();
    let nfs = "[[zone]]\nname = \"lan\"\ntrusted = true\ncidrs = [\"127.0.0.0/8\"]\n\
         [[export]]\nname = \"main\"\ndataset = \"main\"\nzones = [\"lan\"]\n\
         [[listener]]\nname = \"nfs\"\nprotocol = \"nfs\"\naddress = \"127.0.0.1\"\nport = 0\nzones = [\"lan\"]\n";
    let server = Server::start_with(dir.path(), "unlimited", nfs);
    let address = {
        let log = server.log.lock().unwrap();
        let line = log.iter().find(|l| l.contains("listening")).unwrap();
        let rest = line.split("address=").nth(1).unwrap();
        rest.split(' ').next().unwrap().to_owned()
    };
    // ONC RPC NULL of NFSv3 (RFC 5531), one record; the answer repeats the transaction id.
    let null = || {
        let mut stream = std::net::TcpStream::connect(&address).unwrap();
        stream
            .set_read_timeout(Some(Duration::from_secs(2)))
            .unwrap();
        let words: [u32; 11] = [0x8000_0028, 77, 0, 2, 100_003, 3, 0, 0, 0, 0, 0];
        let call: Vec<u8> = words.iter().flat_map(|w| w.to_be_bytes()).collect();
        stream.write_all(&call).unwrap();
        let mut answer = [0; 28];
        stream.read_exact(&mut answer).unwrap();
        assert_eq!(answer[4..12], [0, 0, 0, 77, 0, 0, 0, 1]);
        assert_eq!(answer[24..], [0, 0, 0, 0]);
    };
    null();
    server.run("quota on main --yes", 0);
    let head =
        "PATCH /v1/datasets/main/quotas/user-7 HTTP/1.1\r\nHost: x\r\nContent-Length: 18\r\n\r\n";
    let mut open = Vec::new();
    for i in 0..60 {
        let mut stream = UnixStream::connect(&server.socket).unwrap();
        let request = match i % 3 {
            // Half a body, nothing at all, and a request whose answer is never read.
            0 => format!("{head}{{\"files_"),
            1 => String::new(),
            _ => "GET /v1/status HTTP/1.1\r\nHost: x\r\n\r\n".to_owned(),
        };
        let _ = stream.write_all(request.as_bytes());
        open.push(stream);
        null();
    }
    drop(open);
    // The half request changed nothing, and the channel is free again.
    let mut out = server.nerofs("quota show main --user 7 --output json");
    for _ in 0..100 {
        if out.status.success() {
            break;
        }
        std::thread::sleep(Duration::from_millis(50));
        out = server.nerofs("quota show main --user 7 --output json");
    }
    assert!(out.status.success(), "{out:?}");
    let quota: Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(quota["files_limit"], Value::Null);
    assert_eq!(server.stop(), 0);
}

/// The check of the stored data of `main`.
/// Everything that is asked of the record, on a real server.
#[test]
fn the_record_of_changes_is_read_and_checked() {
    let dir = private_dir();
    let quiet = Server::start(dir.path());
    for line in ["audit list main", "audit verify main"] {
        let text = quiet.run(line, 1);
        assert!(text.contains("datasets = [\"main\"]"), "{text}");
    }
    assert_eq!(quiet.stop(), 0);

    let other = private_dir();
    let view = other.path().join("view.sock");
    let server = Server::start_with_view(dir.path(), &view, "[audit]\ndatasets = [\"main\"]\n");
    // Each is noted before and after.
    server.run("quota on main --yes", 0);
    server.run("quota off main", 0);
    let texts = |line: &str| -> Vec<String> {
        let all = server.json(line, 0);
        let events = all["events"].as_array().unwrap().iter();
        events
            .map(|e| {
                let text = e["text"].as_str().unwrap_or_default();
                format!("{} {text}", e["kind"].as_str().unwrap())
            })
            .collect()
    };
    let admin = [
        "admin_ended quota_off done",
        "admin_started quota_off",
        "admin_ended quota_on done",
        "admin_started quota_on",
    ];
    let end = Instant::now() + Duration::from_secs(20);
    while texts("audit list main --kind admin") != admin {
        assert!(Instant::now() < end, "{:?}", texts("audit list main"));
        std::thread::sleep(Duration::from_millis(100));
    }
    assert_eq!(texts("audit list main --kind admin --count 1"), admin[..1]);
    assert_eq!(texts("audit list main --kind admin --since 1h"), admin);
    let me = rustix_uid();
    assert_eq!(
        texts(&format!("audit list main --kind admin --user {me}")),
        admin
    );
    for none in [
        format!("--user {}", me + 1),
        "--until 1h".to_owned(),
        "--path x".to_owned(),
    ] {
        let line = format!("audit list main --kind admin {none}");
        assert_eq!(texts(&line), Vec::<String>::new(), "{line}");
    }
    assert!(
        server
            .run("audit list main --since never", 2)
            .contains("2026-12-24")
    );
    let text = server.run("audit list main", 0);
    assert!(text.contains("administrator  quota_off done"), "{text}");
    let raw = |query: &str| {
        call(
            &server.socket,
            "GET",
            &format!("/v1/datasets/main/audit?{query}"),
            "",
        )
    };
    for bad in [
        "limit=0",
        "limit=1001",
        "limit=1&limit=1",
        "what=read,made",
        "what=",
        "before=x",
        "uid=-1",
        "path=..",
        "path=%2f",
        "since=1.5",
        "colour=red",
    ] {
        let (status, e) = raw(bad);
        assert_eq!(
            (status, &e["error"]["code"]),
            (400, &json!("bad_request")),
            "{bad}"
        );
    }
    // Its names are not for the page without a login.
    assert_eq!(call(&view, "GET", "/v1/datasets/main/audit", "").0, 404);
    assert_eq!(
        call(&view, "POST", "/v1/datasets/main/audit/verify", "{}").0,
        403
    );

    // The pages of one question are one reading, and the path that was looked for is not told.
    let end = Instant::now() + Duration::from_secs(20);
    let readings = || {
        let (_, all) = raw("what=record");
        let events: Vec<Value> = all["events"].as_array().unwrap().clone();
        let read = events.iter().filter(|e| e["kind"] == "record_read");
        read.map(|e| e["text"].as_str().unwrap().to_owned())
            .collect::<Vec<_>>()
    };
    while !readings()
        .iter()
        .any(|t| t == "changes what=admin path=...")
    {
        assert!(Instant::now() < end, "{:?}", readings());
        std::thread::sleep(Duration::from_millis(100));
    }
    std::thread::sleep(Duration::from_millis(1500));
    let own = readings()
        .iter()
        .filter(|t| *t == "changes what=record")
        .count();
    assert_eq!(own, 1, "{:?}", readings());

    let text = server.run("audit verify main", 0);
    assert!(
        text.contains("whole from event 1 on") && text.contains("It cannot find"),
        "{text}"
    );
    let heads = server.audit("record_head", 2);
    assert!(heads.len() >= 2, "{heads:?}");
    for line in &heads {
        let head = line.split("head=").nth(1).unwrap();
        let head = head
            .trim_start_matches(['\\', '"'])
            .split([' ', '"'])
            .next()
            .unwrap();
        let text = server.run(&format!("audit verify main --head {head}"), 0);
        assert!(text.contains("once ended as you said"), "{head}: {text}");
        let (record, rest) = head.split_once(':').unwrap();
        let (number, hash) = rest.split_once(':').unwrap();
        let back = |s: &str| s.chars().rev().collect::<String>();
        for (other, why) in [
            (format!("{record}:{number}:{}", back(hash)), "written anew"),
            (format!("{}:{rest}", back(record)), "another record than"),
        ] {
            let text = server.run(&format!("audit verify main --head {other}"), 4);
            assert!(text.contains(why), "{text}");
        }
    }
    assert!(
        server
            .run("audit verify main --head 7", 1)
            .contains("record:number:hash")
    );
    assert_eq!(server.stop(), 0);
}

/// The socket for the page: it shows the record, asks for whom, and has an end.
#[test]
fn the_socket_for_the_record_shows_it_page_by_page() {
    let (dir, other) = (private_dir(), private_dir());
    let socket = other.path().join("audit.sock");
    let audit = format!(
        "[audit]\ndatasets = [\"main\"]\nkeep_days = 30\nsocket = \"{}\"\n",
        socket.display()
    );
    let server = Server::start_with(dir.path(), "unlimited", &audit);
    server.run("quota on main --yes", 0);
    let get = |path: &str| call(&socket, "GET", path, "");
    assert_eq!(
        get("/v1/audit"),
        (
            200,
            json!({"datasets": [{"name": "main", "opened": false, "strict": false, "keep_days": 30}]})
        )
    );
    for (method, path) in [
        ("GET", "/v1/status"),
        ("GET", "/v1/overview"),
        ("GET", "/v1/datasets/main/quotas"),
        ("GET", "/v1/datasets/main/versions?path=/"),
        ("GET", "/v1/my/anna/days"),
        ("GET", "/v1/spaces"),
        ("POST", "/v1/datasets/main/permissions"),
        ("POST", "/v1/datasets/main/story"),
        ("GET", "/v1/datasets/main/snapshots"),
        ("GET", "/v1/datasets/main/snapshots/1/folder?path=/"),
        ("DELETE", "/v1/datasets/main/snapshots/1/changes"),
        ("POST", "/v1/datasets/main/audit"),
        ("POST", "/v1/datasets/main/audit/verify"),
    ] {
        let (status, e) = call(&socket, method, path, "");
        assert_eq!(
            (status, &e["error"]["code"]),
            (403, &json!("audit_only")),
            "{path}"
        );
    }
    let page = |query: &str| get(&format!("/v1/datasets/main/audit?{query}"));
    for bad in [
        "",
        "by=",
        "by=%20",
        "by=a%0Ab",
        "by=%FF",
        &format!("by={}", "a".repeat(101)),
        "by=a&by=b",
    ] {
        assert_eq!(page(bad).0, 400, "{bad}");
    }
    // The other sockets do not take the word of anybody for a name.
    assert_eq!(
        call(&server.socket, "GET", "/v1/datasets/main/audit?by=Anna", "").0,
        400
    );
    assert_eq!(call(&server.socket, "GET", "/v1/audit", "").0, 404);

    let end = Instant::now() + Duration::from_secs(20);
    let mut asked = 0;
    let reader = loop {
        let (status, all) = page("by=Anna%20Neri&limit=1000");
        asked += 1;
        assert_eq!(status, 200, "{all}");
        let events = all["events"].as_array().unwrap();
        if let Some(e) = events.iter().find(|e| e["kind"] == "record_read") {
            break e.clone();
        }
        assert!(Instant::now() < end, "{all}");
        std::thread::sleep(Duration::from_millis(200));
    };
    assert_eq!(
        (&reader["caller"], &reader["uid"]),
        (&json!("Anna Neri"), &Value::Null)
    );
    assert_eq!(reader["text"], "changes");
    let refused = loop {
        let (status, e) = page("by=Anna%20Neri&limit=1");
        asked += 1;
        if status != 200 {
            break e;
        }
        assert!(asked <= 240, "{asked}");
    };
    assert_eq!(
        (asked, &refused["error"]["code"]),
        (241, &json!("too_many"))
    );
    // The command goes on.
    server.run("audit list main", 0);
    assert_eq!(server.stop(), 0);
}

fn scrub_of(server: &Server, exit: i32) -> Value {
    server.json("scrub status main", exit)["datasets"]["main"].clone()
}

/// Starts a check and waits until every part was checked after `since`.
fn scrub_all(server: &Server, exit: i32) -> Value {
    let before = scrub_of(server, exit);
    let ended = |s: &Value| -> Vec<i64> {
        let checks = s["checks"].as_array().unwrap().iter();
        checks
            .map(|c| c["completed_at"].as_i64().unwrap_or(0))
            .collect()
    };
    let old = ended(&before);
    // The times are in whole seconds.
    std::thread::sleep(Duration::from_millis(1100));
    server.run("scrub start main", 0);
    let end = Instant::now() + Duration::from_secs(60);
    loop {
        let out = server.nerofs("scrub status main --output json");
        let now: Value = serde_json::from_slice(&out.stdout).unwrap();
        let now = now["datasets"]["main"].clone();
        let all = ended(&now).iter().zip(&old).all(|(new, old)| new > old);
        if all && now["activity"] != "running" || now["activity"] == "read_only" {
            return now;
        }
        assert!(Instant::now() < end, "the check does not end: {now}");
        std::thread::sleep(Duration::from_millis(50));
    }
}

fn check<'a>(scrub: &'a Value, part: &str) -> &'a Value {
    let checks = scrub["checks"].as_array().unwrap();
    checks.iter().find(|c| c["part"] == part).unwrap()
}

/// Overwrites `len` bytes in the middle of the only file in `dir` whose name ends with `suffix`.
fn damage(dir: &Path, suffix: &str, at: impl FnOnce(u64) -> u64, len: usize) {
    use std::os::unix::fs::FileExt;
    let entries = std::fs::read_dir(dir).unwrap().map(|e| e.unwrap().path());
    let mut found: Vec<PathBuf> = entries
        .filter(|p| p.to_string_lossy().ends_with(suffix))
        .collect();
    assert_eq!(found.len(), 1, "{found:?}");
    let path = found.remove(0);
    let file = std::fs::File::options().write(true).open(path).unwrap();
    let size = file.metadata().unwrap().len();
    file.write_all_at(&vec![0xA5; len], at(size)).unwrap();
    file.sync_all().unwrap();
}

#[test]
fn the_stored_data_is_checked_on_request_and_the_result_stays() {
    let dir = private_dir();
    let server = Server::start(dir.path());
    server.run("quota on main --yes", 0);
    let first = scrub_of(&server, 0);
    assert_eq!(first["activity"], "idle");
    assert_eq!(first["enabled"], true);
    assert_eq!(first["contents_checked"], false);
    assert_eq!(first["interval_days"], 30);
    assert_eq!(check(&first, "metadata")["completed_at"], Value::Null);
    let text = server.run("scrub status", 0);
    assert!(text.contains("not checked yet"), "{text}");
    let refused = server.json("scrub start main --s3-full --yes", 1);
    assert_eq!(refused["error"]["code"], "no_s3");

    let done = scrub_all(&server, 0);
    assert_eq!(done["damaged"], 0);
    assert_eq!(check(&done, "data")["result"], "not_checkable");
    for part in ["metadata", "journal"] {
        let result = &check(&done, part)["result"];
        // A file system without direct reads leaves it open whether the disk itself was read.
        assert!(result == "intact" || result == "unclear", "{part}: {done}");
    }
    assert_eq!(server.audit("scrub_start", 2).len(), 2);

    let text = server.run("scrub stop main", 0);
    assert!(text.contains("in a day"), "{text}");
    let stopped = scrub_of(&server, 0);
    assert_eq!(stopped["activity"], "stopped");
    assert!(stopped["resumes_in_seconds"].as_u64().unwrap() > 86_000);
    server.run("scrub start main", 0);
    assert_ne!(scrub_of(&server, 0)["activity"], "stopped");
    let (status, _) = call(
        &server.socket,
        "POST",
        "/v1/datasets/main/scrub/start",
        "{\"fast\": true}",
    );
    assert_eq!(status, 400);
    assert_eq!(server.stop(), 0);

    let server = Server::start(dir.path());
    let kept = scrub_of(&server, 0);
    assert_ne!(check(&kept, "metadata")["completed_at"], Value::Null);
    assert_eq!(server.stop(), 0);
}

#[test]
fn a_check_that_is_switched_off_runs_only_on_request() {
    let dir = private_dir();
    let server = Server::start_with(
        dir.path(),
        "unlimited",
        "[dataset.scrub]\nenabled = false\n",
    );
    let off = scrub_of(&server, 0);
    assert_eq!(
        (&off["activity"], &off["enabled"]),
        (&json!("off"), &json!(false))
    );
    scrub_all(&server, 0);
    let end = Instant::now() + Duration::from_secs(20);
    while scrub_of(&server, 0)["activity"] != "off" {
        assert!(Instant::now() < end);
        std::thread::sleep(Duration::from_millis(50));
    }
    assert_eq!(server.stop(), 0);
}

/// The journal is repaired from what is known, so nothing is left to do.
#[test]
fn damage_in_the_journal_is_found_and_retired() {
    let dir = private_dir();
    let server = Server::start(dir.path());
    server.run("quota on main --yes", 0);
    for i in 1..50 {
        server.run(&format!("quota set main --user {i} --files 9"), 0);
    }
    damage(&dir.path().join("j"), ".nerojrnl", |_| 200, 16);
    let done = scrub_all(&server, 0);
    assert_eq!(done["damaged"], 0, "{done}");
    assert_ne!(done["last_repaired_at"], Value::Null, "{done}");
    assert_eq!(server.json("quota show main --user 7", 0)["files_limit"], 9);
    assert_eq!(server.stop(), 0);
    let server = Server::start(dir.path());
    assert_eq!(
        server.json("quota show main --user 49", 0)["files_limit"],
        9
    );
    assert_ne!(scrub_of(&server, 0)["last_repaired_at"], Value::Null);
    assert_eq!(server.stop(), 0);
}

#[test]
fn damage_in_the_metadata_is_reported_and_stops_writes() {
    let dir = private_dir();
    let server = Server::start(dir.path());
    server.run("quota on main --yes", 0);
    let blocks = |size: u64| size / 4096;
    // Whatever block it is: the check knows every one that was written.
    damage(
        &dir.path().join("m"),
        ".redb",
        |size| blocks(size) / 2 * 4096,
        4096,
    );
    let _ = scrub_all(&server, 0);
    let found = scrub_of(&server, 4);
    assert!(found["damaged"].as_u64().unwrap() > 0, "{found}");
    let text = server.run("scrub status main", 4);
    assert!(text.contains("damaged and not repaired"), "{text}");
    assert!(server.run("scrub start main", 1).contains("read-only"));
    assert!(server.run("status", 4).contains("READ-ONLY"));
}

/// A dataset whose calls wait until the test lets them go.
#[derive(Default)]
struct Slow {
    held: Mutex<bool>,
    wake: Condvar,
    on: std::sync::atomic::AtomicBool,
    hold_space: bool,
    hold_quotas: bool,
    readers: std::sync::atomic::AtomicUsize,
    refuses: bool,
}

impl Slow {
    fn held() -> Arc<Self> {
        Arc::new(Self {
            held: Mutex::new(true),
            ..Self::default()
        })
    }

    fn release(&self) {
        *self.held.lock().unwrap() = false;
        self.wake.notify_all();
    }

    fn wait(&self) {
        let held = self.held.lock().unwrap();
        let _held = self.wake.wait_while(held, |h| *h).unwrap();
    }
}

struct SlowDataset(&'static str, Arc<Slow>);

const IMAGE: &str = "0123456789abcdef0123456789abcdef";

impl AdminDataset for SlowDataset {
    fn name(&self) -> &str {
        self.0
    }
    fn id(&self) -> DatasetId {
        "00000000000000000000000000000001".parse().unwrap()
    }
    fn failures(&self) -> Option<Vec<FailureCause>> {
        Some(Vec::new())
    }
    fn refuses_new_files(&self) -> bool {
        self.1.refuses
    }
    fn way(&self, _: &[Vec<u8>]) -> Result<Vec<Attr>> {
        Err(Error::new(ErrorKind::Unsupported, "not here"))
    }
    fn folders(&self, _: InodeId, _: u32) -> Result<(Vec<Vec<u8>>, bool)> {
        Err(Error::new(ErrorKind::Unsupported, "not here"))
    }
    fn access_with(
        &self,
        _: &Principal,
        _: InodeId,
        _: AccessMask,
        _: AccessFlags,
    ) -> Result<AccessMask> {
        Err(Error::new(ErrorKind::Unsupported, "not here"))
    }
    fn space(&self) -> Result<StatFs> {
        if self.1.hold_space {
            self.1.wait();
        }
        Ok(StatFs {
            total_bytes: 10,
            free_bytes: 9,
            avail_bytes: 8,
            total_files: 1,
            free_files: 1,
            avail_files: 1,
        })
    }
    fn quota_accounting(&self) -> Result<bool> {
        Ok(self.1.on.load(std::sync::atomic::Ordering::SeqCst))
    }
    fn set_quota_accounting(&self, on: bool) -> Result<()> {
        self.1.wait();
        self.1.on.store(on, std::sync::atomic::Ordering::SeqCst);
        Ok(())
    }
    fn quota(&self, subject: QuotaSubject) -> Result<QuotaStatus> {
        Ok(QuotaStatus {
            subject,
            usage: QuotaUsage::default(),
            limits: QuotaLimits::default(),
            default: QuotaLimits::default(),
        })
    }
    fn list_quotas(&self, after: Option<QuotaSubject>, limit: usize) -> Result<Vec<QuotaStatus>> {
        if self.1.hold_quotas {
            self.1
                .readers
                .fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            self.1.wait();
        }
        let first = match after {
            Some(QuotaSubject::User(id)) => id + 1,
            _ => 1,
        };
        let last = (first..=2500).take(limit);
        last.map(|id| self.quota(QuotaSubject::User(id))).collect()
    }
    fn set_quota(&self, _: QuotaSubject, _: QuotaLimits) -> Result<()> {
        // The channel must turn this into an answer.
        panic!("a bug");
    }
    fn verify_quotas(&self) -> Result<Vec<QuotaMismatch>> {
        Ok(vec![QuotaMismatch {
            subject: QuotaSubject::User(7),
            stored: None,
            counted: Some(QuotaUsage {
                bytes: 1 << 90,
                inodes: 1,
            }),
        }])
    }
    fn make_backup_image(&self, stop: &dyn Fn() -> bool) -> Result<BackupImage> {
        self.1.wait();
        if stop() {
            return Err(Error::new(ErrorKind::Unavailable, "the server is stopping"));
        }
        if self.1.refuses {
            return Err(Error::new(ErrorKind::NoSpace, "so many bytes are missing"));
        }
        Ok(BackupImage {
            id: IMAGE.to_owned(),
            lsn: 7,
            taken: 1_766_577_840,
            metadata_dir: "/m".to_owned(),
            journal_dir: "/j".to_owned(),
            data_dir: "/d".to_owned(),
            packs: 2,
            pack_bytes: 3,
            metadata_bytes: 4,
            damaged_chunks: 0,
            damaged_files: 0,
            keys: None,
            root_key_checked: None,
        })
    }
    fn release_backup_image(&self, id: &str) -> Result<bool> {
        if id == IMAGE {
            Ok(true)
        } else {
            Err(Error::new(ErrorKind::NotFound, "another image"))
        }
    }
    fn snapshots(&self) -> Result<SnapshotsNow> {
        // Quiet for two hours beside a long upload, which is no problem.
        let sample = SnapshotSample {
            quiet: Duration::from_secs(7200),
            silent: Duration::from_secs(7200),
            ..SnapshotSample::default()
        };
        let keeps = SnapshotSchedule {
            hourly: 24,
            daily: 0,
            weekly: 0,
            monthly: 0,
        };
        Ok(SnapshotsNow {
            records: vec![SnapshotRecord {
                snapshot_id: 9,
                name: "x".to_owned(),
                created: Timestamp::new(1_766_577_840, 0).unwrap(),
                origin: SnapshotOrigin::Manual,
                keep_until: None,
                alloc_next: 1,
                state: SnapshotState::Live,
                hold_mode: HoldMode::None,
                hold_until: None,
                profile: SemanticProfile::Posix,
                sealed: None,
            }],
            schedule: Some(ScheduleNow {
                keeps,
                next: None,
                not_needed: Vec::new(),
                sample,
            }),
            collects: true,
        })
    }
    fn create_snapshot(&self, _: &str) -> Result<SnapshotRecord> {
        // The channel must turn this into an answer.
        panic!("a bug");
    }
    fn delete_snapshot(&self, _: u64) -> Result<()> {
        panic!("a bug");
    }
    fn keep_snapshot(&self, _: u64, _: bool) -> Result<(SnapshotRecord, bool)> {
        panic!("not asked here")
    }
    fn snapshot_folder(&self, _: u64, _: &[Vec<u8>], _: u64, _: u32) -> Result<FolderNow> {
        panic!("not asked here")
    }
    fn path_versions(&self, _: &[Vec<u8>]) -> Result<Vec<PathVersion>> {
        panic!("not asked here")
    }
    /// Lasts until it is told to stop.
    fn recover(&self, _: RecoverRequest<'_>, stop: &dyn Fn() -> bool) -> Result<Recovered> {
        while !stop() {
            std::thread::sleep(Duration::from_millis(5));
        }
        Err(Error::new(ErrorKind::Unavailable, "told to stop"))
    }
    fn keeps_snapshots(&self) -> Result<bool> {
        Ok(true)
    }
    fn days_for(&self, _: &Person) -> Result<Vec<SnapshotRecord>> {
        panic!("not asked here")
    }
    fn folder_for(&self, _: &Person, _: u64, _: &[Vec<u8>], _: u64, _: u32) -> Result<FolderNow> {
        panic!("not asked here")
    }
    fn versions_for(&self, _: &Person, _: &[Vec<u8>]) -> Result<Vec<PathVersion>> {
        panic!("not asked here")
    }
    fn recover_for(
        &self,
        _: &Person,
        _: RecoverRequest<'_>,
        _: &dyn Fn() -> bool,
    ) -> Result<Recovered> {
        panic!("not asked here")
    }
    fn find_for(
        &self,
        _: &Person,
        _: Option<&[u8]>,
        _: &str,
        _: &dyn Fn() -> bool,
    ) -> Result<FoundList> {
        panic!("not asked here")
    }
    fn folder_story(
        &self,
        _: Option<&Person>,
        _: &[Vec<u8>],
        _: &dyn Fn() -> bool,
    ) -> Result<FolderStory> {
        panic!("not asked here")
    }
    fn folder_changes(
        &self,
        _: Option<&Person>,
        _: &[Vec<u8>],
        _: u64,
        _: &dyn Fn() -> bool,
    ) -> Result<FolderCompared> {
        panic!("not asked here")
    }
    fn take_from_bin(&self, _: &Person, _: &[u8], _: &InBin, _: &str) -> Result<Vec<Vec<u8>>> {
        panic!("not asked here")
    }
    fn scrub(&self) -> Result<ScrubView> {
        panic!("not asked here")
    }
    fn start_scrub(&self, _: bool) -> Result<()> {
        panic!("not asked here")
    }
    fn pause_scrub(&self) -> Result<()> {
        panic!("not asked here")
    }
}

/// The channel alone, on its own runtime.
struct Channel {
    runtime: tokio::runtime::Runtime,
    channel: Option<AdminChannel>,
    socket: PathBuf,
    _dir: tempfile::TempDir,
}

impl Channel {
    fn start(datasets: Vec<Arc<dyn AdminDataset>>) -> Self {
        let dir = private_dir();
        let socket = dir.path().join("admin.sock");
        let runtime = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(2)
            .enable_all()
            .build()
            .unwrap();
        let guard = runtime.enter();
        let channel = AdminChannel::start(&socket, datasets, &[]).unwrap();
        drop(guard);
        Self {
            runtime,
            channel: Some(channel),
            socket,
            _dir: dir,
        }
    }

    fn slow(slow: &Arc<Slow>) -> Self {
        Self::start(vec![
            Arc::new(SlowDataset("slow", Arc::clone(slow))),
            Arc::new(SlowDataset("other", Arc::new(Slow::default()))),
        ])
    }

    fn call(&self, method: &str, path: &str, body: &str) -> (u16, Value) {
        call(&self.socket, method, path, body)
    }

    fn stop(&mut self, patience: Duration) -> bool {
        let channel = self.channel.take().unwrap();
        self.runtime.block_on(channel.stop(patience))
    }

    fn finished(&self, dataset: &str, id: &str) -> Job {
        for _ in 0..200 {
            let (_, job) = self.call("GET", &format!("/v1/datasets/{dataset}/jobs/{id}"), "");
            let job: Job = serde_json::from_value(job).unwrap();
            if job.state != JobState::Running {
                return job;
            }
            std::thread::sleep(Duration::from_millis(20));
        }
        panic!("the job does not end");
    }
}

const ON: &str = "{\"enabled\": true}";

/// The files are served from the same threads. Whoever asks a disk that hangs again and again, and leaves
/// each time, must not take them all.
#[test]
fn a_disk_that_hangs_keeps_one_thread_however_often_it_is_asked() {
    let slow = Arc::new(Slow {
        held: Mutex::new(true),
        hold_quotas: true,
        on: true.into(),
        ..Slow::default()
    });
    let mut channel = Channel::slow(&slow);
    let ask = "GET /v1/datasets/slow/quotas HTTP/1.1\r\nHost: x\r\n\r\n";
    for _ in 0..40 {
        let mut stream = UnixStream::connect(&channel.socket).unwrap();
        stream.write_all(ask.as_bytes()).unwrap();
        std::thread::sleep(Duration::from_millis(10));
    }
    let (status, answer) = channel.call("GET", "/v1/datasets/slow/quotas", "");
    assert_eq!((status, &answer["error"]["code"]), (503, &json!("busy")));
    assert_eq!(slow.readers.load(std::sync::atomic::Ordering::SeqCst), 1);
    // The others are asked as before.
    assert_eq!(channel.call("GET", "/v1/status", "").0, 200);
    slow.release();
    let (status, _) = channel.call("GET", "/v1/datasets/slow/quotas", "");
    assert_eq!(status, 200);
    assert!(channel.stop(Duration::from_secs(5)));
}

/// After a restart such a dataset stays closed, so it must be told also when nobody looks for alerts.
#[test]
fn a_dataset_that_refuses_new_files_is_told_without_the_alerts() {
    let mut channel = Channel::slow(&Arc::new(Slow {
        refuses: true,
        ..Slow::default()
    }));
    let (_, all) = channel.call("GET", "/v1/status", "");
    assert_eq!(all["alerts_checked_at"], 0);
    assert_eq!(all["datasets"][0]["alerts"][0]["code"], "new-files-refused");
    assert_eq!(all["datasets"][1]["alerts"], json!([]));
    assert!(channel.stop(Duration::from_secs(5)));
}

#[test]
fn work_goes_on_without_its_caller_and_one_at_a_time() {
    let slow = Slow::held();
    let mut channel = Channel::slow(&slow);
    // The caller sends the request and leaves at once.
    let mut gone = UnixStream::connect(&channel.socket).unwrap();
    gone.write_all(
        format!("PUT /v1/datasets/slow/quota-accounting HTTP/1.1\r\nHost: x\r\nContent-Length: {}\r\n\r\n{ON}", ON.len())
            .as_bytes(),
    )
    .unwrap();
    let mut first_byte = [0];
    gone.read_exact(&mut first_byte).unwrap();
    drop(gone);

    let (status, all) = channel.call("GET", "/v1/status", "");
    assert_eq!(status, 200);
    let all: Status = serde_json::from_value(all).unwrap();
    let job = all.datasets[0].last_job.clone().unwrap();
    assert_eq!(job.state, JobState::Running);

    for (method, path, body) in [
        ("PUT", "quota-accounting", ON),
        ("POST", "quota-check", ""),
        ("PATCH", "quotas/user-5", "{\"files_limit\": 1}"),
        ("POST", "snapshots", "{\"name\":\"y\"}"),
        ("DELETE", "snapshots/9", "{\"confirm\":\"slow@x\"}"),
    ] {
        let (status, e) = channel.call(method, &format!("/v1/datasets/slow/{path}"), body);
        assert_eq!(
            (status, &e["error"]["code"]),
            (409, &json!("busy")),
            "{path}"
        );
    }
    // The other dataset is not concerned.
    let (status, other) = channel.call("PUT", "/v1/datasets/other/quota-accounting", ON);
    assert_eq!(status, 202);
    channel.finished("other", other["id"].as_str().unwrap());

    slow.release();
    let ended = channel.finished("slow", &job.id);
    assert!(ended.result.unwrap().changed);
    // Nothing to do is answered at once.
    let (status, again) = channel.call("PUT", "/v1/datasets/slow/quota-accounting", ON);
    assert_eq!((status, &again["state"]), (200, &json!("done")));
    assert_eq!(again["result"]["changed"], false);

    let (_, check) = channel.call("POST", "/v1/datasets/slow/quota-check", "");
    let found = channel.finished("slow", check["id"].as_str().unwrap());
    let found = serde_json::to_value(found.result.unwrap()).unwrap();
    assert_eq!(
        found["differences"],
        json!([{
            "subject": "user-7", "stored": null,
            "counted": {"space": "1237940039285380274899124224", "files": 1}
        }])
    );
    let out = nerofs(&channel.socket, "quota check slow");
    assert_eq!(out.status.code(), Some(4));
    assert!(
        String::from_utf8(out.stdout)
            .unwrap()
            .contains("nerofs quota repair slow")
    );

    // A panic is a failure with an answer, and the dataset is free again.
    for _ in 0..2 {
        let (status, e) = channel.call(
            "PATCH",
            "/v1/datasets/slow/quotas/user-5",
            "{\"files_limit\": 1}",
        );
        assert_eq!((status, &e["error"]["code"]), (500, &json!("failed")));
        // Nobody knows how far it came.
        for (method, path, body) in [
            ("POST", "", "{\"name\":\"y\"}"),
            ("DELETE", "/9", "{\"confirm\":\"slow@x\"}"),
        ] {
            let path = format!("/v1/datasets/slow/snapshots{path}");
            let (status, job) = channel.call(method, &path, body);
            assert_eq!(status, 202, "{job}");
            let ended = channel.finished("slow", job["id"].as_str().unwrap());
            assert_eq!(ended.state, JobState::Failed);
            assert_eq!(ended.error.unwrap().code, "outcome_unknown");
        }
    }
    let out = nerofs(&channel.socket, "snapshot list slow");
    assert_eq!(out.status.code(), Some(0));
    assert!(channel.stop(Duration::from_secs(5)));
}

#[test]
fn long_lists_come_in_pages() {
    let mut channel = Channel::slow(&Arc::new(Slow::default()));
    let (_, job) = channel.call("PUT", "/v1/datasets/slow/quota-accounting", ON);
    channel.finished("slow", job["id"].as_str().unwrap());
    let (_, page) = channel.call("GET", "/v1/datasets/slow/quotas?limit=2&after=user-9", "");
    assert_eq!(page["quotas"][0]["subject"], "user-10");
    assert_eq!(page["next"], "user-11");
    let (_, last) = channel.call("GET", "/v1/datasets/slow/quotas?after=user-1500", "");
    assert_eq!(last["quotas"].as_array().unwrap().len(), 1000);
    assert_eq!(last["next"], Value::Null);
    let out = nerofs(&channel.socket, "quota list slow --output json");
    let all: Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(all["quotas"].as_array().unwrap().len(), 2500);
    channel.stop(Duration::from_secs(5));
}

#[test]
fn a_disk_that_hangs_does_not_hide_the_status_or_keep_the_server() {
    let slow = Arc::new(Slow {
        held: Mutex::new(true),
        hold_space: true,
        ..Slow::default()
    });
    let mut channel = Channel::slow(&slow);
    let begin = Instant::now();
    // More questions than the channel has connections: only the first waits for the disk.
    for _ in 0..20 {
        let (status, s) = channel.call("GET", "/v1/status", "");
        assert_eq!(status, 200);
        assert_eq!(s["datasets"][0]["space"], Value::Null);
        assert_eq!(s["datasets"][0]["state"], "writable");
        assert_eq!(s["datasets"][1]["space"]["available_bytes"], "8");
    }
    assert!(
        begin.elapsed() < Duration::from_secs(9),
        "{:?}",
        begin.elapsed()
    );
    let begin = Instant::now();
    assert!(!channel.stop(Duration::from_millis(300)));
    assert!(begin.elapsed() < Duration::from_secs(3));
    assert!(!channel.socket.exists());
    slow.release();
}

#[test]
fn everybody_who_asks_at_once_learns_the_free_space() {
    let slow = Arc::new(Slow {
        held: Mutex::new(true),
        hold_space: true,
        ..Slow::default()
    });
    let mut channel = Channel::slow(&slow);
    let callers: Vec<_> = (0..8)
        .map(|_| {
            let socket = channel.socket.clone();
            std::thread::spawn(move || call(&socket, "GET", "/v1/status", "").1)
        })
        .collect();
    std::thread::sleep(Duration::from_millis(200));
    slow.release();
    for caller in callers {
        let status = caller.join().unwrap();
        assert_eq!(status["datasets"][0]["space"]["total_bytes"], "10");
    }
    assert!(channel.stop(Duration::from_secs(5)));
}

#[test]
fn a_backup_image_is_a_job_and_is_released_at_once() {
    let slow = Arc::new(Slow::default());
    let mut channel = Channel::slow(&slow);
    let base = "/v1/datasets/slow/backup-image";
    let (status, job) = channel.call("POST", base, "");
    assert_eq!(
        (status, &job["action"]),
        (202, &json!("backup_image")),
        "{job}"
    );
    let done = channel.finished("slow", job["id"].as_str().unwrap());
    assert_eq!(done.state, JobState::Done);
    let image = serde_json::to_value(done.result.unwrap().image.unwrap()).unwrap();
    // Just these: a dataset that is not encrypted has no keys.
    assert_eq!(
        image,
        json!({"id": IMAGE, "lsn": 7, "taken": 1_766_577_840, "metadata_dir": "/m", "journal_dir": "/j",
               "data_dir": "/d", "packs": 2, "pack_bytes": 3, "metadata_bytes": 4})
    );
    // The status does not repeat where it is.
    let (_, status) = channel.call("GET", "/v1/status", "");
    assert_eq!(
        status["datasets"][0]["last_job"]["result"]["image"],
        Value::Null
    );

    let out = nerofs(&channel.socket, "backup-image make slow --output json");
    let said: Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(said["result"]["image"]["id"], IMAGE, "{said}");
    let out = nerofs(&channel.socket, "backup-image make slow");
    let text = String::from_utf8(out.stdout).unwrap();
    assert!(
        text.contains(&format!("backup-image release slow {IMAGE}")),
        "{text}"
    );

    let (status, job) = channel.call("DELETE", &format!("{base}/{IMAGE}"), "");
    assert_eq!(
        (status, &job["result"]["changed"]),
        (200, &json!(true)),
        "{job}"
    );
    let other = "f".repeat(32);
    let (status, e) = channel.call("DELETE", &format!("{base}/{other}"), "");
    assert_eq!(
        (status, &e["error"]["code"]),
        (404, &json!("not_found")),
        "{e}"
    );
    let out = nerofs(
        &channel.socket,
        &format!("backup-image release slow {IMAGE}"),
    );
    assert_eq!(out.status.code(), Some(0));
    for (method, path, expected) in [
        ("GET", base.to_owned(), 405),
        ("POST", format!("{base}/{IMAGE}"), 405),
    ] {
        assert_eq!(
            channel.call(method, &path, "").0,
            expected,
            "{method} {path}"
        );
    }
    assert!(channel.stop(Duration::from_secs(5)));
}

#[test]
fn a_backup_image_without_room_says_what_is_missing() {
    let mut channel = Channel::slow(&Arc::new(Slow {
        refuses: true,
        ..Slow::default()
    }));
    let out = nerofs(&channel.socket, "backup-image make slow");
    let text = String::from_utf8(out.stderr).unwrap();
    assert_eq!(out.status.code(), Some(1), "{text}");
    assert!(text.contains("so many bytes are missing"), "{text}");
    assert!(channel.stop(Duration::from_secs(5)));
}

#[test]
fn a_stop_ends_the_making_of_a_backup_image() {
    let slow = Slow::held();
    let mut channel = Channel::slow(&slow);
    let (status, _) = channel.call("POST", "/v1/datasets/slow/backup-image", "");
    assert_eq!(status, 202);
    let theirs = Arc::clone(&slow);
    let release = std::thread::spawn(move || {
        std::thread::sleep(Duration::from_millis(200));
        theirs.release();
    });
    // It ends because it is told, not only because the disk answered.
    assert!(channel.stop(Duration::from_secs(10)));
    release.join().unwrap();
}

#[test]
fn a_command_that_loses_sight_of_its_work_says_so() {
    let slow = Slow::held();
    let mut channel = Channel::slow(&slow);
    let socket = channel.socket.clone();
    let command = std::thread::spawn(move || nerofs(&socket, "quota on slow --yes"));
    let end = Instant::now() + Duration::from_secs(5);
    while channel.call("GET", "/v1/status", "").1["datasets"][0]["last_job"].is_null() {
        assert!(Instant::now() < end, "the work did not start");
        std::thread::sleep(Duration::from_millis(20));
    }
    // Silent connections take every place, and any that gets free, until the command gives up.
    let mut silent = Vec::new();
    let end = Instant::now() + Duration::from_secs(30);
    while !command.is_finished() && Instant::now() < end {
        silent.push(UnixStream::connect(&channel.socket).unwrap());
        std::thread::sleep(Duration::from_millis(20));
    }
    slow.release();
    let out = command.join().unwrap();
    assert_eq!(out.status.code(), Some(3), "{out:?}");
    let text = String::from_utf8(out.stderr).unwrap();
    assert!(
        text.contains("the work was started") && !text.contains("nothing was done"),
        "{text}"
    );
    drop(silent);
    assert!(channel.stop(Duration::from_secs(5)));
}

#[test]
fn a_command_cut_off_by_a_stop_says_what_happened() {
    let slow = Slow::held();
    let mut channel = Channel::slow(&slow);
    let socket = channel.socket.clone();
    let command = std::thread::spawn(move || nerofs(&socket, "quota on slow --yes"));
    let end = Instant::now() + Duration::from_secs(5);
    while channel.call("GET", "/v1/status", "").1["datasets"][0]["last_job"].is_null() {
        assert!(Instant::now() < end, "the work did not start");
        std::thread::sleep(Duration::from_millis(20));
    }
    assert!(!channel.stop(Duration::from_millis(50)));
    let out = command.join().unwrap();
    slow.release();
    assert_eq!(out.status.code(), Some(3), "{out:?}");
    let text = String::from_utf8(out.stderr).unwrap();
    for part in ["the server stopped", "files are not affected", "again"] {
        assert!(text.contains(part), "{part} not in {text}");
    }
}

#[test]
fn a_job_is_found_after_others_and_nothing_starts_once_the_stop_gave_up() {
    let slow = Slow::held();
    let mut channel = Channel::slow(&slow);
    let (_, first) = channel.call("PUT", "/v1/datasets/other/quota-accounting", ON);
    let first = first["id"].as_str().unwrap();
    channel.finished("other", first);
    for _ in 0..3 {
        let (_, check) = channel.call("POST", "/v1/datasets/other/quota-check", "{}");
        channel.finished("other", check["id"].as_str().unwrap());
    }
    assert_eq!(channel.finished("other", first).state, JobState::Done);

    channel.call("PUT", "/v1/datasets/slow/quota-accounting", ON);
    // A connection from before the stop, whose request comes after the server stopped waiting.
    let mut open = UnixStream::connect(&channel.socket).unwrap();
    // They are accepted in turn, so once this one is answered the server has the other.
    channel.call("GET", "/v1/status", "");
    let socket = channel.socket.clone();
    let late = std::thread::spawn(move || {
        // The server takes its socket away once it no longer waits, and then ends what is open.
        while UnixStream::connect(&socket).is_ok() {
            std::thread::sleep(Duration::from_millis(5));
        }
        let request = "POST /v1/datasets/other/quota-check HTTP/1.1\r\nHost: x\r\n\r\n";
        let _ = open.write_all(request.as_bytes());
        let mut answer = String::new();
        let _ = open.read_to_string(&mut answer);
        answer
    });
    let waited = channel.stop(Duration::from_millis(300));
    let answer = late.join().unwrap();
    // Before anything can fail: the slow dataset would hold up the end of the test.
    slow.release();
    assert!(!waited);
    assert!(answer.contains("503"), "{answer}");
}

/// It can take hours, and starts again after the restart; the server must not wait for it, nor be killed.
#[test]
fn a_stop_ends_a_recovery() {
    let mut channel = Channel::slow(&Arc::new(Slow::default()));
    let id = {
        let (_, list) = channel.call("GET", "/v1/datasets/slow/snapshots", "");
        list["snapshots"][0]["id"].as_str().unwrap().to_owned()
    };
    let path = format!("/v1/datasets/slow/snapshots/{id}/recover");
    let (status, job) = channel.call("POST", &path, r#"{"path": "/a"}"#);
    assert_eq!((status, &job["state"]), (202, &json!("running")));
    let (status, e) = channel.call("POST", &path, r#"{"path": "/b"}"#);
    assert_eq!((status, &e["error"]["code"]), (409, &json!("busy")));
    let begun = Instant::now();
    assert!(channel.stop(Duration::from_secs(20)));
    assert!(begun.elapsed() < Duration::from_secs(10));
}

#[test]
fn a_stop_waits_for_running_work_and_refuses_new() {
    let slow = Slow::held();
    let mut channel = Channel::slow(&slow);
    channel.call("PUT", "/v1/datasets/slow/quota-accounting", ON);
    let socket = channel.socket.clone();
    let releaser = std::thread::spawn({
        let slow = Arc::clone(&slow);
        move || {
            std::thread::sleep(Duration::from_millis(300));
            // Still answered, but nothing new starts.
            let refused = call(&socket, "PUT", "/v1/datasets/other/quota-accounting", ON);
            slow.release();
            refused
        }
    });
    assert!(channel.stop(Duration::from_secs(10)));
    let (status, e) = releaser.join().unwrap();
    assert_eq!((status, &e["error"]["code"]), (503, &json!("stopping")));
    assert!(slow.on.load(std::sync::atomic::Ordering::SeqCst));
}

#[test]
fn bad_requests_are_refused_and_do_no_harm() {
    let mut channel = Channel::slow(&Arc::new(Slow::default()));
    let quotas = "/v1/datasets/slow/quotas";
    for (method, path, body, status) in [
        ("GET", "/", "", 404),
        ("GET", "/v1/status/", "", 404),
        ("GET", "/v1/datasets/none/quotas", "", 404),
        ("GET", "/v1/datasets/%73low/quotas", "", 404),
        ("GET", "/v1/datasets/slow/jobs/x", "", 404),
        ("POST", "/v1/status", "", 405),
        ("GET", "/v1/datasets/slow/quota-check", "", 405),
        ("DELETE", "/v1/datasets/slow/quotas/user-1", "", 405),
        ("GET", "/v1/status?x=1", "", 400),
        ("GET", "/v1/datasets/slow/quotas?limit=0", "", 400),
        ("GET", "/v1/datasets/slow/quotas?limit=1001", "", 400),
        ("GET", "/v1/datasets/slow/quotas?limit=1&limit=2", "", 400),
        ("GET", "/v1/datasets/slow/quotas?after=root", "", 400),
        ("GET", "/v1/datasets/slow/quotas/user-x", "", 400),
        ("PUT", "/v1/datasets/slow/quota-accounting", "", 400),
        ("POST", "/v1/datasets/slow/quota-check", "x", 400),
        (
            "POST",
            "/v1/datasets/slow/quota-repair",
            "{\"dry_run\":true}",
            400,
        ),
        (
            "PUT",
            "/v1/datasets/slow/quota-accounting",
            "{\"enabled\":1}",
            400,
        ),
        (
            "PUT",
            "/v1/datasets/slow/quota-accounting",
            "{\"enabled\":true,\"x\":1}",
            400,
        ),
        ("PATCH", "/v1/datasets/slow/quotas/user-1", "{}", 400),
        (
            "PATCH",
            "/v1/datasets/slow/quotas/user-1",
            "{\"bytes\":\"1\"}",
            400,
        ),
        (
            "PATCH",
            "/v1/datasets/slow/quotas/user-0",
            "{\"files_limit\":1}",
            422,
        ),
        ("GET", quotas, "", 409),
        ("PUT", "/v1/datasets/slow/snapshots", "{}", 405),
        ("POST", "/v1/datasets/slow/snapshots", "{}", 400),
        (
            "POST",
            "/v1/datasets/slow/snapshots",
            "{\"name\":\"\"}",
            422,
        ),
        ("GET", "/v1/datasets/slow/snapshots?x=1", "", 400),
        ("GET", "/v1/datasets/slow/snapshots/1", "", 405),
        ("DELETE", "/v1/datasets/slow/snapshots/01", "{}", 400),
        (
            "DELETE",
            "/v1/datasets/slow/snapshots/1",
            "{\"confirm\":\"slow@x\"}",
            404,
        ),
    ] {
        let (got, e) = channel.call(method, path, body);
        assert_eq!(got, status, "{method} {path} {body}: {e}");
        for field in ["code", "message", "next_step", "request_id"] {
            let text = e["error"][field].as_str().unwrap();
            assert!(!text.is_empty(), "{path}: no {field}");
        }
    }
    let (status, _) = channel.call(
        "PUT",
        "/v1/datasets/slow/quota-accounting",
        &format!("{{\"enabled\":{}true}}", " ".repeat(64 * 1024)),
    );
    assert_eq!(status, 400);
    // Not HTTP, and a head that is too long: an error or a closed connection, no crash.
    raw(&channel.socket, "\0\u{1}garbage\r\n\r\n");
    let long = format!("GET /{} HTTP/1.1\r\nHost: x\r\n\r\n", "a".repeat(7000));
    assert_eq!(raw(&channel.socket, &long).0, 404);

    // Silent connections take every place. The next caller is told so, and with twice as many the
    // connection closes at once. The silent ones are thrown out in time.
    let mut silent: Vec<_> = (0..16)
        .map(|_| UnixStream::connect(&channel.socket).unwrap())
        .collect();
    // An earlier request gives its place back a moment after its answer. A silent connection that came
    // before that moment was turned away and holds none, so one more takes the place that got free.
    let mut answer = channel.call("GET", "/v1/status", "");
    for _ in 0..8 {
        if answer.0 != 200 {
            break;
        }
        std::thread::sleep(Duration::from_millis(50));
        silent.push(UnixStream::connect(&channel.socket).unwrap());
        answer = channel.call("GET", "/v1/status", "");
    }
    let (status, e) = answer;
    assert_eq!(
        (status, &e["error"]["code"]),
        (503, &json!("too_many_requests"))
    );
    silent.extend((0..16).map(|_| UnixStream::connect(&channel.socket).unwrap()));
    std::thread::sleep(Duration::from_millis(200));
    let mut over = UnixStream::connect(&channel.socket).unwrap();
    let mut nothing = Vec::new();
    let _ = over.read_to_end(&mut nothing);
    assert!(nothing.is_empty());
    let begin = Instant::now();
    for mut s in silent {
        s.set_read_timeout(Some(Duration::from_secs(15))).unwrap();
        let _ = s.read_to_end(&mut nothing);
    }
    assert!(
        begin.elapsed() < Duration::from_secs(12),
        "{:?}",
        begin.elapsed()
    );
    assert_eq!(channel.call("GET", "/v1/status", "").0, 200);
    assert!(channel.stop(Duration::from_secs(5)));
}

/// The channel and the shares use one dataset: a limit set here stops a writer there, and the
/// channel does not keep the dataset from closing.
#[test]
fn a_limit_stops_a_writer_and_the_dataset_still_closes() {
    let dir = private_dir();
    let config = Config::from_toml_str(&config_text(dir.path())).unwrap();
    let stack = NfsStack::open(&config).unwrap();
    let mut channel = Channel::start(stack.admin_datasets());
    let user = Principal::new(1000, 1000, &[]).unwrap();
    let vfs = Arc::clone(stack.dataset("main").unwrap().vfs().unwrap());
    vfs.create(&user, InodeId::ROOT, b"a", 0o644).unwrap();
    let (_, job) = channel.call("PUT", "/v1/datasets/main/quota-accounting", ON);
    channel.finished("main", job["id"].as_str().unwrap());
    let limit = |n: &str| {
        let body = format!("{{\"files_limit\": {n}}}");
        let (status, change) = channel.call("PATCH", "/v1/datasets/main/quotas/user-1000", &body);
        assert_eq!(status, 200);
        change
    };
    assert_eq!(limit("1")["after"]["files_used"], 1);
    let refused = vfs.create(&user, InodeId::ROOT, b"b", 0o644).unwrap_err();
    assert_eq!(refused.kind(), ErrorKind::QuotaExceeded);
    limit("2");
    vfs.create(&user, InodeId::ROOT, b"b", 0o644).unwrap();
    drop(vfs);
    assert!(channel.stop(Duration::from_secs(5)));
    stack.close().unwrap();
}

/// The socket for the owner's page (ADR-0022) shows what there is and changes nothing, and somebody who
/// takes all its connections does not keep root out.
#[test]
fn the_view_shows_everything_and_changes_nothing() {
    let dir = private_dir();
    let view_dir = private_dir();
    let view = view_dir.path().join("view.sock");
    let more = "[[zone]]\nname = \"lan\"\ntrusted = true\ncidrs = [\"127.0.0.0/8\"]\n\
         [[zone]]\nname = \"far\"\ntrusted = true\ncidrs = [\"192.0.2.0/24\"]\n\
         [[export]]\nname = \"photos\"\ndataset = \"main\"\nzones = [\"lan\", \"far\"]\n\
         [[listener]]\nname = \"nfs\"\nprotocol = \"nfs\"\naddress = \"127.0.0.1\"\nport = 0\nzones = [\"lan\"]\n";
    let server = Server::start_with_view(dir.path(), &view, more);
    let mode = |p: &Path| std::fs::metadata(p).unwrap().permissions().mode() & 0o777;
    assert_eq!((mode(&view), mode(&server.socket)), (0o660, 0o600));

    // The first look for alerts comes a moment after the start.
    let mut all = Value::Null;
    for _ in 0..100 {
        let (status, answer) = call(&view, "GET", "/v1/overview", "");
        assert_eq!(status, 200, "{answer}");
        all = answer;
        if all["places"][0]["data"].is_object() {
            break;
        }
        std::thread::sleep(Duration::from_millis(50));
    }
    assert_eq!(all["status"]["datasets"][0]["name"], "main");
    for place in ["journal", "metadata", "data"] {
        let total = all["places"][0][place]["total_bytes"].as_str().unwrap();
        assert!(total.parse::<u64>().unwrap() > 0, "{place}");
    }
    assert_eq!(all["places"][0]["backup"], Value::Null);
    let zone = |name: &str, prefix: &str, port: Option<u16>| json!({"name": name, "addresses": [prefix], "neronet_uids": null, "port": port});
    assert_eq!(
        all["shares"],
        json!([{
            "name": "photos", "dataset": "main", "path": "/", "root_squash": true, "all_squash": false,
            "zones": [zone("lan", "127.0.0.0/8", Some(0)), zone("far", "192.0.2.0/24", None)],
        }])
    );
    // The page never needs to know where the files are.
    let text = all.to_string();
    assert!(!text.contains(&*dir.path().to_string_lossy()), "{text}");

    for (method, path, body) in [
        ("PUT", "/v1/datasets/main/quota-accounting", ON),
        (
            "PATCH",
            "/v1/datasets/main/quotas/user-7",
            "{\"files_limit\": 1}",
        ),
        ("POST", "/v1/datasets/main/quota-check", ""),
        ("POST", "/v1/datasets/main/quota-repair", ""),
        ("DELETE", "/v1/overview", ""),
        ("POST", "/v1/datasets/main/snapshots", "{\"name\":\"x\"}"),
        (
            "DELETE",
            "/v1/datasets/main/snapshots/1",
            "{\"confirm\":\"main@x\"}",
        ),
        ("PUT", "/v1/alerts/neronet", "{\"enabled\":false}"),
        ("HEAD", "/v1/status", ""),
    ] {
        // In one piece: the refusal does not wait for the body, and the connection closes after it.
        let length = body.len();
        let request = format!(
            "{method} {path} HTTP/1.1\r\nHost: x\r\nContent-Length: {length}\r\n\r\n{body}"
        );
        assert_eq!(raw(&view, &request).0, 403, "{method} {path}");
    }
    // Nor are they saved without a stop, and the page cannot ask.
    let (status, e) = call(&server.socket, "POST", "/v1/datasets/main/backup-image", "");
    assert_eq!(
        (status, &e["error"]["code"]),
        (409, &json!("needs_object_mode")),
        "{e}"
    );
    let step = e["error"]["next_step"].as_str().unwrap();
    assert!(step.contains("nerofs-backup create"), "{step}");
    assert_eq!(
        call(&view, "POST", "/v1/datasets/main/backup-image", "").0,
        403
    );
    // Plain files have no snapshots, and it says what to do instead.
    for (method, body) in [("GET", ""), ("POST", "{\"name\":\"x\"}")] {
        let path = "/v1/datasets/main/snapshots";
        let (status, e) = call(&server.socket, method, path, body);
        assert_eq!(
            (status, &e["error"]["code"]),
            (409, &json!("needs_object_mode"))
        );
        let step = e["error"]["next_step"].as_str().unwrap();
        assert!(step.contains("make backups"), "{step}");
    }
    assert_eq!(call(&view, "GET", "/v1/datasets/main/snapshots", "").0, 409);
    // Where the alerts go is not for the page.
    assert_eq!(call(&view, "GET", "/v1/alerts/neronet", "").0, 404);
    assert!(server.audit("admin_started", 0).is_empty());

    let taken: Vec<_> = (0..64)
        .map(|_| UnixStream::connect(&view).unwrap())
        .collect();
    let status = server.json("status", 0);
    assert_eq!(status["datasets"][0]["quota_accounting"], false);
    drop(taken);
    assert_eq!(server.stop(), 0);
    assert!(!view.exists());
}

fn config_with_spaces(root: &Path, socket: &Path) -> String {
    let r = root.display();
    config_text(root)
        + &format!(
            "[[zone]]\nname = \"bridge\"\ntrusted = true\ncidrs = [\"127.0.0.1/32\"]\n\
             [[dataset]]\nname = \"people\"\njournal_dir = \"{r}/pj\"\nmetadata_dir = \"{r}/pm\"\ndata_dir = \"{r}/pd\"\n\
             [spaces]\ndataset = \"people\"\nzones = [\"bridge\"]\nmax_spaces = 3\nmax_space_gib = 100\nmax_total_gib = 150\n\
             socket = \"{}\"\n",
            socket.display()
        )
}

#[test]
fn spaces_from_the_command_line_survive_a_kill() {
    let dir = private_dir();
    let door_dir = private_dir();
    let text = config_with_spaces(dir.path(), &door_dir.path().join("spaces.sock"));
    let mut server = Server::start_text(dir.path(), "unlimited", &text);

    assert!(server.run("space list", 0).contains("no spaces yet"));
    let made = server.run("space create anna --size 100GiB", 0);
    assert!(
        made.contains("anna is ready") && made.contains("100.0 GiB"),
        "{made}"
    );
    assert!(made.contains("/space-1900000000"), "{made}");
    assert!(
        server
            .run("space create anna --size 100GiB", 0)
            .contains("there already")
    );
    assert!(
        server
            .run("space create root --size 1GiB", 1)
            .contains("another name")
    );
    assert!(
        server
            .run("space create bruno --size 51GiB", 1)
            .contains("150 GiB")
    );
    assert!(
        server
            .run("space limit anna --size 40GiB", 0)
            .contains("40.0 GiB")
    );
    server.run("space create bruno --size 51GiB", 0);

    // Two lines for each request, also for one that was refused, and one with the number.
    for (needle, lines) in [
        ("action=\"space_create\"", 10),
        ("action=\"space_limit\"", 2),
        ("event=\"space_made\"", 2),
    ] {
        let found = server.audit(needle, lines);
        assert_eq!(found.len(), lines, "{needle}: {found:?}");
    }

    // The limits of the spaces are not to be taken away by the side.
    let off = server.run("quota off people", 1);
    assert!(off.contains("holds spaces"), "{off}");
    let none = server.run("quota set people --user 1900000000 --space none", 1);
    assert!(none.contains("holds spaces"), "{none}");
    assert!(server.run("quota list people", 0).contains("40.0 GiB"));

    // Killed right after the answer.
    server.child.kill().unwrap();
    server.child.wait().unwrap();
    let server = Server::start_text(dir.path(), "unlimited", &text);
    let list = server.json("space list", 0);
    assert_eq!(list["spaces"][0]["name"], "anna");
    assert_eq!(list["spaces"][0]["space_limit"], (40_u64 << 30).to_string());
    assert_eq!(list["spaces"][1]["id"], 1_900_000_001);

    assert!(server.run("space close anna", 0).contains("is closed"));
    assert!(server.run("space list", 0).contains("closed"));
    assert!(
        server
            .run("space create anna --size 1GiB", 1)
            .contains("closed space")
    );
    server.run("space create anna --size 1GiB --beside-closed", 0);
    server.run("space close anna", 0);
    assert!(server.run("space open anna", 1).contains("--id"));
    server.run("space open anna --id 1900000000", 0);
    assert_eq!(server.stop(), 0);
}

/// The page may know what a space is called, and nothing more about it.
#[test]
fn the_view_tells_the_names_of_spaces_and_nothing_else_of_them() {
    let (dir, doors, other) = (private_dir(), private_dir(), private_dir());
    let view = other.path().join("view.sock");
    let text = config_with_spaces(dir.path(), &doors.path().join("spaces.sock"));
    let shown = format!("[admin]\nview_socket = \"{}\"\n", view.display());
    let text = text.replacen("[admin]\n", &shown, 1);
    let mut server = Server::start_text(dir.path(), "unlimited", &text);
    let names = || {
        let (status, all) = call(&view, "GET", "/v1/overview", "");
        assert_eq!(status, 200);
        assert!(!all["shares"].to_string().contains("anna"), "{all}");
        all["spaces"].clone()
    };
    assert_eq!(names(), json!([]));
    server.run("space create anna --size 1GiB", 0);
    server.run("space create bruno --size 1GiB", 0);
    server.run("space close anna", 0);
    let want = json!([
        {"name": "anna", "id": 1_900_000_000, "open": false},
        {"name": "bruno", "id": 1_900_000_001, "open": true},
    ]);
    assert_eq!(names(), want);
    let (status, e) = call(&view, "GET", "/v1/spaces", "");
    assert_eq!(status, 404, "{e}");

    // After a hard stop it knows them before anybody asks for the list.
    server.child.kill().unwrap();
    server.child.wait().unwrap();
    let server = Server::start_text(dir.path(), "unlimited", &text);
    let mut again = names();
    let sorted = again.as_array_mut().unwrap();
    sorted.sort_by_key(|s| s["id"].as_u64());
    assert_eq!(again, want);
    server.run("space open anna", 0);
    let open = names();
    assert!(open.as_array().unwrap().iter().all(|s| s["open"] == true));
    assert_eq!(server.stop(), 0);
}

/// Anything else beside the spaces would make every later order for them fail.
#[test]
fn a_recovery_puts_nothing_among_the_spaces() {
    let dir = private_dir();
    let door_dir = private_dir();
    let text = config_with_spaces(dir.path(), &door_dir.path().join("spaces.sock"));
    let native = "[[dataset]]\nname = \"people\"\n";
    let object =
        format!("{native}mode = \"object\"\nencryption = false\nlocal_capacity_gib = 200\n");
    let server = Server::start_text(dir.path(), "unlimited", &text.replace(native, &object));
    server.run("space create anna --size 10GiB", 0);
    server.run("snapshot create people monday", 0);
    for asked in [
        "/open/anna",
        "/open",
        "/open/anna --to /",
        "/open/anna --to /closed",
    ] {
        let said = server.run(&format!("snapshot recover people monday {asked}"), 1);
        assert!(said.contains("among the spaces"), "{asked}: {said}");
    }
    // Inside a space it is as everywhere.
    server.run(
        "snapshot recover people monday /open/anna --to /open/anna",
        0,
    );
    assert!(server.run("space list", 0).contains("anna"));
    server.run("space create bruno --size 1GiB", 0);
    assert_eq!(server.stop(), 0);
}

#[test]
fn the_socket_for_spaces_does_nothing_else() {
    let dir = private_dir();
    let door_dir = private_dir();
    let door = door_dir.path().join("spaces.sock");
    let server = Server::start_text(
        dir.path(),
        "unlimited",
        &config_with_spaces(dir.path(), &door),
    );
    let mode = std::fs::metadata(&door).unwrap().permissions().mode();
    assert_eq!(mode & 0o777, 0o660);

    let wanted = "{\"name\":\"anna\",\"space_limit\":\"1073741824\"}";
    let (status, made) = call(&door, "POST", "/v1/spaces", wanted);
    assert_eq!((status, &made["changed"]), (200, &json!(true)), "{made}");
    let id = made["space"]["id"].as_u64().unwrap();
    assert_eq!(
        call(&door, "POST", "/v1/spaces", wanted).1["changed"],
        false
    );
    assert_eq!(
        call(&door, "GET", "/v1/spaces", "").1["spaces"][0]["name"],
        "anna"
    );

    // Everything outside, whatever the method.
    for (method, path) in [
        ("GET", "/v1/status"),
        ("GET", "/v1/overview"),
        ("GET", "/v1/datasets/people/quotas"),
        ("PATCH", "/v1/datasets/people/quotas/user-1900000000"),
        ("PUT", "/v1/datasets/people/quota-accounting"),
        ("POST", "/v1/datasets/people/snapshots"),
        ("PUT", "/v1/alerts/neronet"),
        ("GET", "/v1/spacesx"),
        ("GET", "//v1/spaces"),
        ("GET", "/"),
    ] {
        assert_eq!(call(&door, method, path, "{}").0, 403, "{method} {path}");
    }
    // Nothing deletes, and no name is a path.
    assert_eq!(call(&door, "DELETE", "/v1/spaces/anna", "{}").0, 405);
    assert_eq!(call(&door, "DELETE", "/v1/spaces", "{}").0, 405);
    assert_eq!(call(&door, "GET", "/v1/spaces/anna/files", "").0, 404);
    for bad in ["../main", "a/b", "", "root"] {
        let body = json!({"name": bad, "space_limit": "1073741824"}).to_string();
        assert_eq!(call(&door, "POST", "/v1/spaces", &body).0, 422, "{bad}");
    }

    // A change must name the number, and it must be that of the name.
    let close = "/v1/spaces/anna/close";
    assert_eq!(call(&door, "POST", close, "{}").0, 400);
    assert_eq!(call(&door, "POST", close, "{\"id\":7}").0, 404);
    let limit = "{\"space_limit\":\"2147483648\"}";
    assert_eq!(call(&door, "PATCH", "/v1/spaces/anna", limit).0, 400);
    let right = json!({ "id": id }).to_string();
    assert_eq!(call(&door, "POST", close, &right).0, 200);

    // What only the file server may do.
    let open = call(&door, "POST", "/v1/spaces/anna/open", &right);
    assert_eq!(
        (open.0, &open.1["error"]["code"]),
        (403, &json!("file_server_only"))
    );
    let beside = "{\"name\":\"anna\",\"space_limit\":\"1073741824\",\"beside_closed\":true}";
    assert_eq!(call(&door, "POST", "/v1/spaces", beside).0, 403);
    let taken = call(&door, "POST", "/v1/spaces", wanted);
    assert_eq!(
        (taken.0, &taken.1["error"]["code"]),
        (409, &json!("name_closed"))
    );
    server.run("space open anna", 0);
    assert_eq!(server.stop(), 0);
    assert!(!door.exists());
}

#[test]
fn a_server_without_spaces_says_how_to_have_them() {
    let dir = private_dir();
    let server = Server::start(dir.path());
    let text = server.run("space list", 1);
    assert!(text.contains("[spaces]"), "{text}");
    assert_eq!(server.stop(), 0);
}
