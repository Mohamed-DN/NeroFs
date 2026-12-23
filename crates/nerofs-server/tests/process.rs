// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Mohamed-DN and NeroFS contributors
// Additional permission under AGPL-3.0 section 7: NeroFS Plugin Exception 1.0 (LICENSE-EXCEPTION.md)

//! Black-box tests of `nerofs-server serve`: default configuration, signals, refusals
//! (WP-MB1 acceptance criteria 3 and 7, ADR-0008 test 3).

#[cfg(target_os = "linux")]
use std::collections::HashSet;
use std::io::{self, BufRead, BufReader, Write};
use std::path::Path;
use std::process::{Child, Command, Stdio};
use std::sync::{Mutex, MutexGuard, PoisonError, mpsc};
use std::time::{Duration, Instant};

use tempfile::NamedTempFile;

fn config_file(contents: &str) -> io::Result<NamedTempFile> {
    let mut file = NamedTempFile::new()?;
    file.write_all(contents.as_bytes())?;
    Ok(file)
}

struct Serving {
    child: Child,
    lines: mpsc::Receiver<String>,
}

fn spawn_serve(config: &Path) -> io::Result<Serving> {
    let mut child = Command::new(env!("CARGO_BIN_EXE_nerofs-server"))
        .args(["serve", "--config"])
        .arg(config)
        .stderr(Stdio::piped())
        .stdout(Stdio::null())
        .spawn()?;
    let stderr = child
        .stderr
        .take()
        .ok_or_else(|| io::Error::other("no stderr"))?;
    let (tx, rx) = mpsc::channel();
    std::thread::spawn(move || {
        for line in BufReader::new(stderr).lines().map_while(Result::ok) {
            if tx.send(line).is_err() {
                break;
            }
        }
    });
    Ok(Serving { child, lines: rx })
}

impl Serving {
    /// Reads stderr lines until one contains `needle` (or the process ends / 10 s pass).
    fn wait_for(&self, needle: &str) -> io::Result<Vec<String>> {
        let deadline = Instant::now() + Duration::from_secs(10);
        let mut seen = Vec::new();
        loop {
            let left = deadline.saturating_duration_since(Instant::now());
            match self.lines.recv_timeout(left) {
                Ok(line) => {
                    let hit = line.contains(needle);
                    seen.push(line);
                    if hit {
                        return Ok(seen);
                    }
                }
                Err(_) => {
                    return Err(io::Error::other(format!(
                        "`{needle}` not seen; stderr so far: {seen:?}"
                    )));
                }
            }
        }
    }

    fn signal(&self, name: &str) -> io::Result<()> {
        let status = Command::new("kill")
            .arg(format!("-{name}"))
            .arg(self.child.id().to_string())
            .status()?;
        if status.success() {
            Ok(())
        } else {
            Err(io::Error::other("kill failed"))
        }
    }

    fn wait_exit(&mut self) -> io::Result<Option<i32>> {
        let deadline = Instant::now() + Duration::from_secs(10);
        loop {
            if let Some(status) = self.child.try_wait()? {
                return Ok(status.code());
            }
            if Instant::now() > deadline {
                self.child.kill()?;
                return Err(io::Error::other("the server did not exit"));
            }
            std::thread::sleep(Duration::from_millis(20));
        }
    }
}

/// Held by every test that opens a TCP listener, so that [`NewListeners`] sees one test at a time.
static LISTENERS: Mutex<()> = Mutex::new(());

fn listeners_lock() -> MutexGuard<'static, ()> {
    LISTENERS.lock().unwrap_or_else(PoisonError::into_inner)
}

/// Counts the listening TCP sockets this user opened since `start`. The server does not let other
/// processes read its descriptors, so its sockets are found in the system tables by comparison.
#[cfg(target_os = "linux")]
struct NewListeners {
    before: HashSet<String>,
    _one_at_a_time: MutexGuard<'static, ()>,
}

#[cfg(target_os = "linux")]
impl NewListeners {
    fn start() -> io::Result<Self> {
        let guard = listeners_lock();
        Ok(Self {
            before: Self::inodes()?,
            _one_at_a_time: guard,
        })
    }

    fn count(&self) -> io::Result<usize> {
        Ok(Self::inodes()?.difference(&self.before).count())
    }

    /// Inodes of this user's sockets in state LISTEN (`0A`).
    fn inodes() -> io::Result<HashSet<String>> {
        use std::os::unix::fs::MetadataExt;
        let uid = std::fs::metadata("/proc/self")?.uid().to_string();
        let mut inodes = HashSet::new();
        for table in ["tcp", "tcp6"] {
            let text = match std::fs::read_to_string(format!("/proc/net/{table}")) {
                Ok(text) => text,
                // A kernel without IPv6 has no such sockets either.
                Err(e) if table == "tcp6" && e.kind() == io::ErrorKind::NotFound => continue,
                Err(e) => return Err(e),
            };
            for line in text.lines().skip(1) {
                let cols: Vec<&str> = line.split_whitespace().collect();
                if let [_, _, _, "0A", _, _, _, owner, _, inode, ..] = cols[..]
                    && owner == uid
                {
                    inodes.insert(inode.to_owned());
                }
            }
        }
        Ok(inodes)
    }
}

#[test]
fn the_default_configuration_serves_nothing_and_exits_zero_on_sigterm() -> io::Result<()> {
    let example = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../config/nerofs.example.toml");
    // Only systemd creates /run/nerofs. The server refuses a directory that others can write to.
    let dir = tempfile::Builder::new()
        .permissions(std::os::unix::fs::PermissionsExt::from_mode(0o700))
        .tempdir()?;
    let text = std::fs::read_to_string(example)?;
    assert!(text.contains("/run/nerofs/"));
    let own = text.replace("/run/nerofs/", &format!("{}/", dir.path().display()));
    let example = dir.path().join("nerofs.toml");
    std::fs::write(&example, own)?;
    #[cfg(target_os = "linux")]
    let listeners = NewListeners::start()?;
    let mut s = spawn_serve(&example)?;
    let seen = s.wait_for("nerofs-server ready")?;
    assert!(
        seen.iter().any(|l| l.contains("no listener configured")),
        "{seen:?}"
    );
    #[cfg(target_os = "linux")]
    assert_eq!(listeners.count()?, 0, "the default config opened a socket");
    s.signal("TERM")?;
    let rest = s.wait_for("nerofs-server stopped")?;
    assert!(
        rest.iter().any(|l| l.contains("SIGTERM received")),
        "{rest:?}"
    );
    assert_eq!(s.wait_exit()?, Some(0));
    Ok(())
}

#[test]
fn sigint_also_stops_the_server_cleanly() -> io::Result<()> {
    let file = config_file("config_version = 2\n")?;
    let mut s = spawn_serve(file.path())?;
    s.wait_for("nerofs-server ready")?;
    s.signal("INT")?;
    s.wait_for("nerofs-server stopped")?;
    assert_eq!(s.wait_exit()?, Some(0));
    Ok(())
}

fn nfs_config(root: &Path) -> String {
    let r = root.display();
    format!(
        "config_version = 2\n\
         [[zone]]\nname = \"lan\"\ntrusted = true\ncidrs = [\"127.0.0.0/8\"]\n\
         [[dataset]]\nname = \"tank\"\njournal_dir = \"{r}/j\"\nmetadata_dir = \"{r}/m\"\ndata_dir = \"{r}/d\"\n\
         [[export]]\nrequire_reserved_port = false\nname = \"tank\"\ndataset = \"tank\"\nzones = [\"lan\"]\n\
         [[listener]]\nname = \"nfs\"\nprotocol = \"nfs\"\naddress = \"127.0.0.1\"\nport = 0\nzones = [\"lan\"]\n\
         [[listener]]\nname = \"portmap\"\nprotocol = \"rpcbind\"\naddress = \"127.0.0.1\"\nport = 0\nzones = [\"lan\"]\n"
    )
}

#[test]
fn nfs_listeners_open_the_datasets_and_close_them_on_sigterm() -> io::Result<()> {
    use std::os::unix::fs::PermissionsExt;
    let dir = tempfile::tempdir()?;
    let file = config_file(&nfs_config(dir.path()))?;
    #[cfg(target_os = "linux")]
    let listeners = NewListeners::start()?;
    #[cfg(not(target_os = "linux"))]
    let _one_at_a_time = listeners_lock();
    let mut s = spawn_serve(file.path())?;
    s.wait_for("nerofs-server ready")?;
    #[cfg(target_os = "linux")]
    assert_eq!(listeners.count()?, 2);
    s.signal("TERM")?;
    s.wait_for("nerofs-server stopped")?;
    assert_eq!(s.wait_exit()?, Some(0));
    for name in ["dataset-id", "nfs-handle-keys"] {
        let mode = std::fs::metadata(dir.path().join("m").join(name))?
            .permissions()
            .mode();
        assert_eq!(mode & 0o777, 0o600, "{name}");
    }
    // A second run reuses the identity and the keys and recovers a closed dataset.
    let id = std::fs::read_to_string(dir.path().join("m/dataset-id"))?;
    let mut s = spawn_serve(file.path())?;
    s.wait_for("nerofs-server ready")?;
    s.signal("TERM")?;
    assert_eq!(s.wait_exit()?, Some(0));
    assert_eq!(
        std::fs::read_to_string(dir.path().join("m/dataset-id"))?,
        id
    );
    Ok(())
}

#[test]
fn a_handle_key_file_that_others_can_read_stops_startup() -> io::Result<()> {
    use std::os::unix::fs::PermissionsExt;
    let _one_at_a_time = listeners_lock();
    let dir = tempfile::tempdir()?;
    let file = config_file(&nfs_config(dir.path()))?;
    let mut s = spawn_serve(file.path())?;
    s.wait_for("nerofs-server ready")?;
    s.signal("TERM")?;
    assert_eq!(s.wait_exit()?, Some(0));
    let keys = dir.path().join("m/nfs-handle-keys");
    std::fs::set_permissions(&keys, std::fs::Permissions::from_mode(0o644))?;
    let mut s = spawn_serve(file.path())?;
    let seen = s.wait_for("nfs-handle-keys")?;
    assert!(!seen.iter().any(|l| l.contains("listening")), "{seen:?}");
    assert_eq!(s.wait_exit()?, Some(1));
    Ok(())
}

#[test]
fn an_invalid_config_is_refused_before_logging_starts() -> io::Result<()> {
    let file = config_file(
        "config_version = 2\n[[listener]]\nname = \"nfs\"\nprotocol = \"nfs\"\naddress = \"127.0.0.1\"\nport = 0\nzones = []\n",
    )?;
    let mut s = spawn_serve(file.path())?;
    let seen = s.wait_for("no zones")?;
    assert!(!seen.iter().any(|l| l.contains("starting")), "{seen:?}");
    assert_eq!(s.wait_exit()?, Some(1));
    Ok(())
}

#[test]
fn json_logging_writes_json_lines() -> io::Result<()> {
    let file = config_file("config_version = 2\n[log]\nformat = \"json\"\n")?;
    let mut s = spawn_serve(file.path())?;
    let seen = s.wait_for("nerofs-server ready")?;
    assert!(
        seen.iter().all(|l| l.starts_with('{') && l.ends_with('}')),
        "{seen:?}"
    );
    s.signal("TERM")?;
    assert_eq!(s.wait_exit()?, Some(0));
    Ok(())
}

#[test]
fn log_level_filters_messages() -> io::Result<()> {
    let file = config_file("config_version = 2\n[log]\nlevel = \"error\"\n")?;
    let mut s = spawn_serve(file.path())?;
    // Nothing is logged at error level; give the server time to be up, then stop it.
    std::thread::sleep(Duration::from_millis(500));
    s.signal("TERM")?;
    assert_eq!(s.wait_exit()?, Some(0));
    assert!(
        s.lines.try_iter().next().is_none(),
        "info leaked at level error"
    );
    Ok(())
}

/// Positive control for [`NewListeners`]: it must see a socket this test process listens on, or the
/// "default config opens nothing" test could pass on a parsing bug.
#[cfg(target_os = "linux")]
#[test]
fn the_listening_socket_counter_sees_a_real_listener() -> io::Result<()> {
    let listeners = NewListeners::start()?;
    let listener = std::net::TcpListener::bind("127.0.0.1:0")?;
    assert_eq!(listeners.count()?, 1);
    drop(listener);
    assert_eq!(listeners.count()?, 0);
    Ok(())
}

/// The server is not dumpable: the kernel then hides its memory and descriptors from other processes
/// of the same user. Root sees everything, so there is nothing to check as root.
#[cfg(target_os = "linux")]
#[test]
fn another_process_of_the_same_user_cannot_look_into_the_server() -> io::Result<()> {
    use std::os::unix::fs::MetadataExt;
    if std::fs::metadata("/proc/self")?.uid() == 0 {
        return Ok(());
    }
    let file = config_file("config_version = 2\n")?;
    let mut s = spawn_serve(file.path())?;
    s.wait_for("nerofs-server ready")?;
    for path in ["fd", "mem"] {
        let path = format!("/proc/{}/{path}", s.child.id());
        let e = if path.ends_with("fd") {
            std::fs::read_dir(&path).map(drop)
        } else {
            std::fs::File::open(&path).map(drop)
        };
        assert_eq!(
            e.map_err(|e| e.kind()),
            Err(io::ErrorKind::PermissionDenied),
            "{path}"
        );
    }
    s.signal("TERM")?;
    assert_eq!(s.wait_exit()?, Some(0));
    Ok(())
}
