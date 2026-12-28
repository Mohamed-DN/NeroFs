// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Mohamed-DN and NeroFS contributors
// Additional permission under AGPL-3.0 section 7: NeroFS Plugin Exception 1.0 (LICENSE-EXCEPTION.md)

//! What touches the disk of the key copies, in a process of its own.
//!
//! That disk is often a stick, and one that hangs blocks whoever waits for it so that not even SIGKILL ends
//! it. A thread of the server that waits there keeps the whole server from ending: systemd then waits four
//! times `TimeoutStopSec` before it starts the next one. A process that hangs keeps nobody: the server goes, and
//! `KillMode=process` lets systemd leave the rest behind.
//!
//! The process is this same program (`nerofs-server key-copy-worker`). It gets one [`Job`] on its standard
//! input, for a copy with the root key and the keys, and answers on its standard output. It holds no file of the
//! server, and none of its locks. In library tests, and on systems without `/proc/self/exe`, a thread does it.

use std::io::{Read, Write as _};
#[cfg(unix)]
use std::os::unix::process::CommandExt as _;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Mutex, PoisonError, mpsc};
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

use nerofs_core::rand::OsRng;
use nerofs_core::{Error, ErrorKind, Result};
use nerofs_security::{KeyCopyPlace, PendingKeyCopy};
use serde::{Deserialize, Serialize};
use zeroize::Zeroizing;

use super::{KeysPrint, fit};
use crate::storage;

/// The argument that makes `nerofs-server` such a process.
pub const WORKER: &str = "key-copy-worker";
/// Longest answer. One for a copy names every domain, those that were erased too.
const MAX_ANSWER: u64 = 256 * 1024 * 1024;
/// Longest part of a job. The key store in a copy has at most one small row for each domain.
const MAX_PART: usize = 256 * 1024 * 1024;

/// So long the server still waits once it is told to stop. A process that is slow ends its copy without it.
const STOP_PATIENCE: Duration = Duration::from_secs(5);
/// So often the one who waits looks whether the server stops.
const LOOK: Duration = Duration::from_millis(200);

/// Whether this program knows [`WORKER`].
static IN_PROCESS: AtomicBool = AtomicBool::new(false);
/// What did not answer in time, and the directory it waits for.
static LEFT: Mutex<Vec<(PathBuf, Left)>> = Mutex::new(Vec::new());

/// From now on [`do_it`] starts processes. For a program whose first argument [`WORKER`] leads to
/// [`run_worker`].
pub fn use_worker_processes() {
    IN_PROCESS.store(cfg!(target_os = "linux"), Ordering::SeqCst);
}

/// Whether the server was told to stop.
static STOPS: AtomicBool = AtomicBool::new(false);

/// The server was told to stop: nobody waits for long any more.
pub fn stop_waiting_for_workers() {
    STOPS.store(true, Ordering::SeqCst);
}

fn wait_for<T>(told: &mpsc::Receiver<T>, patience: Duration) -> Result<T, mpsc::RecvTimeoutError> {
    let mut end = Instant::now() + patience;
    let mut stops = false;
    loop {
        if !stops && STOPS.load(Ordering::SeqCst) {
            stops = true;
            end = end.min(Instant::now() + STOP_PATIENCE);
        }
        let rest = end.saturating_duration_since(Instant::now());
        match told.recv_timeout(rest.min(LOOK)) {
            Err(mpsc::RecvTimeoutError::Timeout) if rest > LOOK => {}
            done => return done,
        }
    }
}

/// Another directory of this server, and what it is for.
type Others = Vec<(String, PathBuf)>;

/// What is to be done in a directory for key copies.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub(super) enum Job {
    /// Follows symlinks.
    RealPath,
    /// Whether it is fit and prepared.
    Look { others: Others },
    /// Writes a copy, whose secret comes with the job.
    Write { marker: String, others: Others },
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub(super) enum Answer {
    Path(PathBuf),
    Prepared(bool),
    Written {
        /// What the file of the copy holds, as the disk gave it back.
        keys: KeysPrint,
        /// When the root key was last tried.
        root_key_checked: Option<i64>,
    },
    Failed {
        kind: String,
        message: String,
    },
}

enum Left {
    Process(Child),
    Thread(JoinHandle<()>),
}

impl Left {
    fn has_ended(&mut self) -> bool {
        match self {
            Self::Process(child) => !matches!(child.try_wait(), Ok(None)),
            Self::Thread(thread) => thread.is_finished(),
        }
    }
}

fn hangs() -> Error {
    Error::new(
        ErrorKind::Unavailable,
        "the disk of copy_dir does not answer. If it stays so, disconnect it and restart the server",
    )
}

fn left() -> std::sync::MutexGuard<'static, Vec<(PathBuf, Left)>> {
    LEFT.lock().unwrap_or_else(PoisonError::into_inner)
}

/// The processes that still wait for a disk. They outlive this program, and keep the disks that it had mounted in
/// use until they end.
pub fn workers_left() -> Vec<u32> {
    let mut left = left();
    left.retain_mut(|(_, l)| !l.has_ended());
    left.iter()
        .filter_map(|(_, l)| match l {
            Left::Process(child) => Some(child.id()),
            Left::Thread(_) => None,
        })
        .collect()
}

/// Refuses while something still waits for the disk of `dir`: they would only become more.
fn nobody_waits(dir: &Path) -> Result<()> {
    let mut left = left();
    left.retain_mut(|(_, l)| !l.has_ended());
    if left.iter().any(|(d, _)| d == dir) {
        return Err(hangs());
    }
    Ok(())
}

/// Does `job` in `dir`, or gives up after `patience`. Then it is left alone, and until it has ended, the next one
/// for that directory is refused.
pub(super) fn do_it(
    dir: &Path,
    job: &Job,
    secret: Zeroizing<Vec<u8>>,
    patience: Duration,
) -> Result<Answer> {
    let answer = if IN_PROCESS.load(Ordering::SeqCst) {
        in_a_process(dir, job, secret, patience)?
    } else {
        let (place, job) = (dir.to_owned(), job.clone());
        in_a_thread(dir, patience, move || Ok(perform(&place, job, &secret)))?
    };
    match answer {
        Answer::Failed { kind, message } => Err(Error::new(kind_of(&kind), message)),
        good => Ok(good),
    }
}

/// Runs `work`, which uses the disk of `dir`, in a thread of its own.
pub(super) fn in_a_thread<T: Send + 'static>(
    dir: &Path,
    patience: Duration,
    work: impl FnOnce() -> Result<T> + Send + 'static,
) -> Result<T> {
    nobody_waits(dir)?;
    let (tell, told) = mpsc::sync_channel(1);
    let thread = std::thread::Builder::new()
        .name("nerofs-keycopy".to_owned())
        .spawn(move || drop(tell.send(work())))
        .map_err(Error::from)?;
    match wait_for(&told, patience) {
        Ok(result) => result,
        Err(mpsc::RecvTimeoutError::Timeout) => {
            left().push((dir.to_owned(), Left::Thread(thread)));
            Err(hangs())
        }
        Err(mpsc::RecvTimeoutError::Disconnected) => Err(defect()),
    }
}

pub(super) fn defect() -> Error {
    Error::new(
        ErrorKind::Io,
        "a defect in the server ended this attempt (see above)",
    )
}

fn in_a_process(
    dir: &Path,
    job: &Job,
    secret: Zeroizing<Vec<u8>>,
    patience: Duration,
) -> Result<Answer> {
    nobody_waits(dir)?;
    let head = serde_json::to_vec(&(dir, job)).map_err(|_| defect())?;
    let cannot = |e| storage::io("cannot start", Path::new(WORKER), e);
    // Also after an upgrade this is the program that runs, and not the new one.
    let mut command = Command::new("/proc/self/exe");
    #[cfg(unix)]
    command.arg0("nerofs-server");
    let mut child = command
        .arg(WORKER)
        .env_clear()
        .current_dir("/")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .map_err(cannot)?;
    let (Some(mut to), Some(from)) = (child.stdin.take(), child.stdout.take()) else {
        return Err(defect());
    };
    let (tell, told) = mpsc::sync_channel(1);
    // This one waits for a pipe and not for a disk, so it keeps nobody from ending.
    let talk = move || {
        let length = |part: &[u8]| u32::try_from(part.len()).unwrap_or(u32::MAX).to_be_bytes();
        let sent = [&length(&head)[..], &head, &length(&secret), &secret]
            .into_iter()
            .try_for_each(|part| to.write_all(part));
        drop((to, secret));
        let mut text = Vec::new();
        let read = from.take(MAX_ANSWER).read_to_end(&mut text);
        let _ = tell.send(sent.and(read).map(|_| text));
    };
    let talking = std::thread::Builder::new()
        .name("nerofs-keycopy".to_owned())
        .spawn(talk);
    let told = match talking {
        Ok(_) => wait_for(&told, patience),
        Err(e) => {
            let _ = child.kill();
            let _ = child.wait();
            return Err(cannot(e));
        }
    };
    if matches!(told, Err(mpsc::RecvTimeoutError::Timeout)) {
        left().push((dir.to_owned(), Left::Process(child)));
        return Err(hangs());
    }
    // Its standard output is closed, so it has ended.
    let _ = child.wait();
    let text = told.map_err(|_| defect())?.map_err(|_| defect())?;
    serde_json::from_slice(&text).map_err(|_| defect())
}

/// The process of [`WORKER`]: one job from `input`, and its answer to `output`.
///
/// # Errors
///
/// A job that cannot be read. What goes wrong with the job itself is an answer.
pub fn run_worker(mut input: impl Read, mut output: impl std::io::Write) -> Result<()> {
    let bad = || Error::new(ErrorKind::InvalidArgument, "this is only for the server");
    let mut part = || -> Result<Zeroizing<Vec<u8>>> {
        let mut length = [0u8; 4];
        input.read_exact(&mut length).map_err(|_| bad())?;
        let length = usize::try_from(u32::from_be_bytes(length)).map_err(|_| bad())?;
        if length > MAX_PART {
            return Err(bad());
        }
        // Its whole size at once: a vector that grows leaves pieces of the keys in memory.
        let mut bytes = Zeroizing::new(vec![0u8; length]);
        input.read_exact(&mut bytes).map_err(|_| bad())?;
        Ok(bytes)
    };
    let (head, secret) = (part()?, part()?);
    let (dir, job): (PathBuf, Job) = serde_json::from_slice(&head).map_err(|_| bad())?;
    let answer = perform(&dir, job, &secret);
    let text = serde_json::to_vec(&answer).map_err(|_| defect())?;
    // Nobody reads it if the server ended meanwhile. The job is done all the same.
    let _ = output.write_all(&text).and_then(|()| output.flush());
    Ok(())
}

fn perform(dir: &Path, job: Job, secret: &[u8]) -> Answer {
    let done = match job {
        Job::RealPath => storage::real_path(dir).map(Answer::Path),
        Job::Look { others } => fit(dir, &others)
            .and_then(|()| KeyCopyPlace::new(dir).is_prepared())
            .map(Answer::Prepared),
        Job::Write { marker, others } => {
            let is_fit = std::sync::Arc::new(move |dir: &Path| fit(dir, &others));
            PendingKeyCopy::from_secret(dir, marker, secret, is_fit)
                .and_then(|copy| copy.write(&mut OsRng))
                .map(|(keys, root_key_checked)| Answer::Written {
                    keys: KeysPrint::of(&keys),
                    root_key_checked,
                })
        }
    };
    done.unwrap_or_else(|e| Answer::Failed {
        kind: e.kind().as_str().to_owned(),
        message: e.message().to_owned(),
    })
}

/// The kinds that somebody asks for. Every other one is a fault of the disk.
fn kind_of(name: &str) -> ErrorKind {
    [
        ErrorKind::NotFound,
        ErrorKind::InvalidArgument,
        ErrorKind::NoSpace,
        ErrorKind::ReadOnly,
        ErrorKind::PermissionDenied,
        ErrorKind::Corrupt,
        ErrorKind::UnsupportedFormat,
        ErrorKind::InvalidConfig,
        ErrorKind::Unavailable,
    ]
    .into_iter()
    .find(|k| k.as_str() == name)
    .unwrap_or(ErrorKind::Io)
}
