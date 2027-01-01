// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Mohamed-DN and NeroFS contributors
// Additional permission under AGPL-3.0 section 7: NeroFS Plugin Exception 1.0 (LICENSE-EXCEPTION.md)

//! The open alerts for the NeroNet node on this host (`plan/phase-3/ALERTS.md`, section 5), which can
//! bring them to a phone. Off until the owner turns it on.
//!
//! One task connects to the node's socket, sends the whole list as one line and reads one line back.
//! Codes, times and ids made for this purpose leave the server; names, paths and the ids of datasets do
//! not. The answer can only say "taken" or "not taken". Nothing here waits for a dataset.
//!
//! The node takes silence for a server that is dead. So it is told when the owner turns this off and when
//! the server is stopped in order.

use std::collections::BTreeMap;
use std::io;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError, TryLockError};
use std::time::{Duration, SystemTime};

use nerofs_api::DEFAULT_NERONET_SOCKET;
use nerofs_core::rand::{OsRng, Rng};
use serde::{Deserialize, Serialize};
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::sync::{oneshot, watch};
use tokio::task::JoinHandle;
use tokio::time::Instant;

use crate::alerts::{Alert, OpenAlerts, read_small, save, unix_time};

/// The version of the message.
const VERSION: u32 = 1;
/// Most problems in one message, as the node wants it.
const MAX_OPEN: usize = 256;
/// Largest answer that is read.
const MAX_ANSWER_BYTES: u64 = 4096;
/// Most characters of the node's reason that are kept.
const MAX_REASON_CHARS: usize = 200;
/// Largest file with the setting.
const MAX_FILE_BYTES: u64 = 1024 * 1024;
/// How long a change of the setting waits for one before it.
const CHANGE_WAIT: Duration = Duration::from_secs(5);
/// Longest path that fits in a socket address.
const MAX_SOCKET_PATH_BYTES: usize = 107;

#[derive(Debug, Clone, Copy)]
struct Timing {
    /// How often the list is compared with what was sent.
    look: Duration,
    /// The whole list is sent again after this long: the node takes silence for a server that is off.
    every: Duration,
    /// After a failure.
    retry: Duration,
    /// For one exchange. The node allows as long.
    exchange: Duration,
    /// For telling the node that nothing more comes. The stop of the server waits for it.
    goodbye: Duration,
    /// A failure of another kind than the last one in the log is logged after this long.
    log_again: Duration,
    /// If nobody has looked at the datasets for this long, the list is worth nothing and is not sent.
    stale: Duration,
}

const TIMING: Timing = Timing {
    look: Duration::from_secs(1),
    every: Duration::from_secs(60),
    retry: Duration::from_secs(15),
    exchange: Duration::from_secs(5),
    goodbye: Duration::from_secs(2),
    log_again: Duration::from_secs(600),
    stale: Duration::from_secs(120),
};

/// The file: what the owner chose, and the ids that stand for names.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Setting {
    on: bool,
    socket: PathBuf,
    server: String,
    /// By the configured name of a dataset. One that is gone keeps its id, in case it comes back.
    subjects: BTreeMap<String, String>,
    /// The socket of a node that still waits for lists, and is to be told that no more come.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    leaving: Option<PathBuf>,
}

fn new_id() -> io::Result<String> {
    let id = OsRng.next_u64().map_err(io::Error::other)?;
    Ok(format!("{id:016x}"))
}

fn is_id(text: &str) -> bool {
    text.len() == 16 && text.bytes().all(|b| b.is_ascii_hexdigit())
}

impl Setting {
    fn load(path: &Path) -> io::Result<Self> {
        let bytes = read_small(path, MAX_FILE_BYTES)?;
        let setting: Self = serde_json::from_slice(&bytes)?;
        let ids = setting.subjects.values().chain([&setting.server]);
        let sockets = setting.leaving.iter().chain([&setting.socket]);
        if !ids.into_iter().all(|id| is_id(id))
            || sockets.into_iter().any(|s| socket_problem(s).is_some())
        {
            return Err(io::Error::other("it does not hold a valid setting"));
        }
        Ok(setting)
    }

    /// The same choice, with another node or none. The one of before is to be told.
    fn moved(self, on: bool, socket: Option<&Path>) -> Self {
        let socket = socket.map_or_else(|| self.socket.clone(), Path::to_path_buf);
        let left = self.on && !(on && socket == self.socket);
        let leaving = if left {
            Some(self.socket)
        } else {
            self.leaving.filter(|l| !(on && *l == socket))
        };
        Self {
            on,
            socket,
            leaving,
            ..self
        }
    }

    /// Gives each of `datasets` an id. Returns whether one was missing.
    fn name_all(&mut self, datasets: &[String]) -> io::Result<bool> {
        let mut new = false;
        for name in datasets {
            if !self.subjects.contains_key(name) {
                self.subjects.insert(name.clone(), new_id()?);
                new = true;
            }
        }
        Ok(new)
    }
}

/// What is wrong with a path for the node's socket.
fn socket_problem(socket: &Path) -> Option<&'static str> {
    if !socket.is_absolute() {
        Some("the path of the socket must begin with /")
    } else if socket.as_os_str().len() > MAX_SOCKET_PATH_BYTES {
        Some("the path of the socket is longer than 107 bytes")
    } else {
        None
    }
}

/// Why the node did not take the list.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum NotTaken {
    /// There is no socket, or nobody listens on it.
    NoNode,
    /// The server's account may not use the socket.
    Forbidden,
    /// The exchange took too long.
    Slow,
    /// The node said no, for this reason. It is text from another program.
    Refused(String),
    /// Anything else.
    Failed(String),
    /// Nobody looks at the datasets any more, so there is no list worth sending.
    NobodyLooks,
    /// The setting is not known: it is still being read, or cannot be.
    Unread(String),
}

impl std::fmt::Display for NotTaken {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::NoNode => f.write_str("no NeroNet node listens on the socket"),
            Self::Forbidden => f.write_str("the server may not use the socket"),
            Self::Slow => f.write_str("the NeroNet node did not answer in time"),
            Self::Refused(why) => write!(f, "the NeroNet node refused the list: {why}"),
            Self::Failed(why) => write!(f, "the exchange with the NeroNet node failed: {why}"),
            Self::NobodyLooks => f.write_str("the server no longer looks for problems"),
            Self::Unread(why) => write!(f, "the setting is not known: {why}"),
        }
    }
}

impl From<io::Error> for NotTaken {
    fn from(e: io::Error) -> Self {
        match e.kind() {
            io::ErrorKind::NotFound | io::ErrorKind::ConnectionRefused => Self::NoNode,
            io::ErrorKind::PermissionDenied => Self::Forbidden,
            // A node whose queue is full.
            io::ErrorKind::TimedOut | io::ErrorKind::WouldBlock => Self::Slow,
            _ => Self::Failed(e.to_string()),
        }
    }
}

/// How it goes, since it was turned on or the server started.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
struct Progress {
    /// Changes with every setting, so that an old attempt is not taken for a new one.
    round: u64,
    /// The setting was acted on: a list was tried, or the node was told that no more come, or there was
    /// nobody to tell.
    tried: bool,
    /// When a list was last taken, by the wall clock. After turning it off: when the node was told.
    taken_at: Option<i64>,
    /// Why the last attempt failed; `None` if it did not, or before the first.
    problem: Option<NotTaken>,
}

/// What the owner sees.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NeroNetState {
    /// Whether the list is sent.
    pub on: bool,
    /// The node's socket; `None` if it was never turned on.
    pub socket: Option<PathBuf>,
    /// The id that stands for this server.
    pub server: Option<String>,
    /// The configured name of each dataset, and the id that stands for it.
    pub subjects: Vec<(String, String)>,
    /// When a list was last taken, in seconds since 1970. If it was turned off: when the node was told.
    pub taken_at: Option<i64>,
    /// Why the last attempt failed. If it was turned off: why the node could not be told.
    pub problem: Option<NotTaken>,
    /// The socket of a node that is still to be told that no more lists come. The server keeps trying.
    pub leaving: Option<PathBuf>,
}

/// What is known of the setting.
#[derive(Debug, Clone)]
enum Held {
    /// Not read yet, or why it could not be.
    Unread(Option<String>),
    /// `None` if it was never turned on.
    Known(Option<Setting>),
}

struct Shared {
    /// `None` if the server has no directory of its own; then it cannot be turned on.
    file: Option<PathBuf>,
    datasets: Vec<String>,
    open: OpenAlerts,
    setting: Mutex<Held>,
    /// One change of the setting at a time.
    changing: Mutex<()>,
    progress: watch::Sender<Progress>,
    /// Whether the first try to read the setting is over, however it ended.
    looked: watch::Sender<bool>,
}

impl Shared {
    fn held(&self) -> MutexGuard<'_, Held> {
        self.setting.lock().unwrap_or_else(PoisonError::into_inner)
    }

    fn setting(&self) -> Option<Setting> {
        match &*self.held() {
            Held::Known(setting) => setting.clone(),
            Held::Unread(_) => None,
        }
    }

    /// Reads the file if that has not succeeded yet. Only for the holder of `changing`.
    fn read(&self) {
        if matches!(*self.held(), Held::Known(_)) {
            return;
        }
        let held = match self.file.as_deref().map(Setting::load) {
            None => Held::Known(None),
            Some(Ok(setting)) => Held::Known(Some(setting)),
            Some(Err(e)) if e.kind() == io::ErrorKind::NotFound => Held::Known(None),
            Some(Err(e)) => Held::Unread(Some(e.to_string())),
        };
        *self.held() = held;
    }

    /// Reads the file from the task. Returns why it could not.
    fn read_now(&self) -> Option<String> {
        let _one = self.one_change();
        self.read();
        if let Held::Unread(why) = &*self.held() {
            return why.clone();
        }
        // A dataset that is new since then.
        let mut setting = self.setting()?;
        let saved = setting
            .name_all(&self.datasets)
            .and_then(|new| match &self.file {
                Some(file) if new => store(file, &setting),
                _ => Ok(()),
            });
        if let Err(e) = saved {
            tracing::warn!(error = %e, "cannot save the ids for NeroNet; they change with a restart");
        }
        *self.held() = Held::Known(Some(setting));
        None
    }

    fn one_change(&self) -> MutexGuard<'_, ()> {
        self.changing.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// The node at `socket` knows that no more lists come. Does not wait for the disk, which may hang while
    /// another node waits for that very alert.
    fn left(self: &Arc<Self>, socket: &Path) {
        if let Held::Known(Some(setting)) = &mut *self.held() {
            setting.leaving.take_if(|l| l == socket);
        }
        let shared = Arc::clone(self);
        // If it cannot be saved, the node is told once more after a restart, which harms nobody.
        drop(tokio::task::spawn_blocking(move || {
            let _one = shared.one_change();
            if let (Some(file), Some(setting)) = (&shared.file, shared.setting())
                && let Err(e) = store(file, &setting)
            {
                tracing::warn!(error = %e, "cannot save the setting of the alerts to NeroNet");
            }
        }));
    }

    /// Notes how it went, unless the owner has changed the setting meanwhile.
    fn note(&self, round: u64, result: Option<&Result<(), NotTaken>>) {
        self.progress.send_if_modified(|p| {
            if p.round != round {
                return false;
            }
            let before = p.clone();
            p.tried = true;
            match result {
                Some(Ok(())) => {
                    p.taken_at = Some(unix_time(SystemTime::now()));
                    p.problem = None;
                }
                Some(Err(e)) => p.problem = Some(e.clone()),
                None => {}
            }
            *p != before
        });
    }
}

/// Turns the delivery on and off, and says how it goes.
#[derive(Clone)]
pub struct NeroNetAlerts(Arc<Shared>);

impl std::fmt::Debug for NeroNetAlerts {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_tuple("NeroNetAlerts").field(&self.state()).finish()
    }
}

/// The running task.
#[derive(Debug)]
pub struct NeroNetTask {
    task: JoinHandle<()>,
    stop: Option<oneshot::Sender<()>>,
    /// Longest wait for the end of the task.
    most: Duration,
}

impl NeroNetTask {
    /// Tells the node that this server stops in order, and ends the task. Takes a few seconds at most.
    pub async fn stop(mut self) {
        if let Some(stop) = self.stop.take() {
            let _ = stop.send(());
        }
        let _ = tokio::time::timeout(self.most, &mut self.task).await;
    }
}

impl Drop for NeroNetTask {
    fn drop(&mut self) {
        self.task.abort();
    }
}

impl NeroNetAlerts {
    /// Sends `open` whenever the owner wants it. `state_dir` keeps the setting over a restart; `datasets`
    /// are the configured names. Needs a Tokio runtime.
    #[must_use]
    pub fn start(
        state_dir: Option<&Path>,
        datasets: Vec<String>,
        open: OpenAlerts,
    ) -> (Self, NeroNetTask) {
        Self::with_timing(state_dir, datasets, open, TIMING)
    }

    fn with_timing(
        state_dir: Option<&Path>,
        datasets: Vec<String>,
        open: OpenAlerts,
        timing: Timing,
    ) -> (Self, NeroNetTask) {
        let file = state_dir.map(|d| d.join("state").join("alerts-neronet.json"));
        let shared = Arc::new(Shared {
            file,
            datasets,
            open,
            setting: Mutex::new(Held::Unread(None)),
            changing: Mutex::new(()),
            progress: watch::channel(Progress::default()).0,
            looked: watch::channel(false).0,
        });
        let (stop, stopped) = oneshot::channel();
        let task = NeroNetTask {
            task: tokio::spawn(run(Arc::clone(&shared), timing, stopped)),
            stop: Some(stop),
            most: timing.goodbye * 2,
        };
        (Self(shared), task)
    }

    /// Turns it on, with the node's `socket`, or else the one of before or the usual one. Waits for the
    /// disk of the server's own directory.
    ///
    /// # Errors
    ///
    /// `InvalidInput` for a path that no socket can have; `Unsupported` if the server has no directory of
    /// its own; `WouldBlock` while another change waits for the disk; errors of the disk. Then it is as
    /// before.
    pub fn turn_on(&self, socket: Option<&Path>) -> io::Result<()> {
        if let Some(problem) = socket.and_then(socket_problem) {
            return Err(io::Error::new(io::ErrorKind::InvalidInput, problem));
        }
        self.change(|old| {
            let old = match old {
                Some(old) => old,
                None => Setting {
                    on: false,
                    socket: DEFAULT_NERONET_SOCKET.into(),
                    server: new_id()?,
                    subjects: BTreeMap::new(),
                    leaving: None,
                },
            };
            let mut setting = old.moved(true, socket);
            setting.name_all(&self.0.datasets)?;
            Ok(Some(setting))
        })
    }

    /// Turns it off. The ids stay, so that turning it on again makes no new server for NeroNet.
    ///
    /// # Errors
    ///
    /// `WouldBlock` while another change waits for the disk; errors of the disk. Then it is as before.
    pub fn turn_off(&self) -> io::Result<()> {
        self.change(|old| Ok(old.map(|old| old.moved(false, None))))
    }

    fn change(
        &self,
        f: impl FnOnce(Option<Setting>) -> io::Result<Option<Setting>>,
    ) -> io::Result<()> {
        let shared = &*self.0;
        let end = Instant::now() + CHANGE_WAIT;
        // On a disk that hangs, each further request would keep a thread for ever.
        let _one = loop {
            match shared.changing.try_lock() {
                Ok(one) => break one,
                Err(TryLockError::Poisoned(one)) => break one.into_inner(),
                Err(TryLockError::WouldBlock) if Instant::now() < end => {
                    std::thread::sleep(Duration::from_millis(20));
                }
                Err(TryLockError::WouldBlock) => {
                    return Err(io::Error::new(
                        io::ErrorKind::WouldBlock,
                        "another change still waits for the disk",
                    ));
                }
            }
        };
        shared.read();
        let held = shared.held().clone();
        // What cannot be read must not turn it on again later. It is kept beside, for whoever looks.
        let mut aside = None;
        let old = match (held, &shared.file) {
            (Held::Known(old), _) => old,
            (Held::Unread(_), Some(file)) => {
                let kept = file.with_extension("unreadable");
                std::fs::rename(file, &kept)?;
                aside = Some((kept, file));
                None
            }
            (Held::Unread(_), None) => None,
        };
        let changed = f(old).and_then(|new| match (&new, &shared.file) {
            (None, _) => Ok(new),
            (Some(setting), Some(file)) => store(file, setting).map(|()| new),
            (Some(_), None) => Err(io::Error::new(
                io::ErrorKind::Unsupported,
                "the server has no directory to remember the setting in",
            )),
        });
        let new = match (changed, aside) {
            (Err(e), Some((kept, file))) => {
                let _ = std::fs::rename(kept, file);
                return Err(e);
            }
            (changed, aside) => {
                let new = changed?;
                if let Some((kept, _)) = aside {
                    tracing::warn!(
                        kept = %kept.display(),
                        "the old setting of the alerts to NeroNet cannot be read and was set aside; if they were \
                         on, NeroNet will say that a server with the old id does not answer"
                    );
                }
                new
            }
        };
        *shared.held() = Held::Known(new);
        shared.progress.send_modify(|p| {
            *p = Progress {
                round: p.round + 1,
                ..Progress::default()
            };
        });
        Ok(())
    }

    /// What the owner sees now.
    #[must_use]
    pub fn state(&self) -> NeroNetState {
        let held = self.0.held().clone();
        let progress = self.0.progress.borrow().clone();
        let (setting, unread) = match held {
            Held::Known(setting) => (setting, None),
            Held::Unread(why) => {
                let why = why.unwrap_or_else(|| "it is still being read".to_owned());
                (None, Some(NotTaken::Unread(why)))
            }
        };
        NeroNetState {
            on: setting.as_ref().is_some_and(|s| s.on),
            socket: setting.as_ref().map(|s| s.socket.clone()),
            server: setting.as_ref().map(|s| s.server.clone()),
            subjects: self
                .0
                .datasets
                .iter()
                .filter_map(|name| {
                    let id = setting.as_ref()?.subjects.get(name)?;
                    Some((name.clone(), id.clone()))
                })
                .collect(),
            taken_at: progress.taken_at,
            problem: unread.or(progress.problem),
            leaving: setting.and_then(|s| s.leaving),
        }
    }

    /// As [`Self::state`], but right after the start of the server it waits, for `most` at the longest, until
    /// the setting was read. Before that nobody could say more than "not known", which is no problem yet.
    pub async fn known(&self, most: Duration) -> NeroNetState {
        let mut looked = self.0.looked.subscribe();
        let _ = tokio::time::timeout(most, looked.wait_for(|done| *done)).await;
        self.state()
    }

    /// As [`Self::state`], after the first attempt with the present setting or after `most`.
    pub async fn tried(&self, most: Duration) -> NeroNetState {
        let mut progress = self.0.progress.subscribe();
        let tried = progress.wait_for(|p| p.tried);
        let _ = tokio::time::timeout(most, tried).await;
        self.state()
    }
}

fn store(file: &Path, setting: &Setting) -> io::Result<()> {
    save(file, &serde_json::to_vec(setting)?)?;
    // "Off" must still be off after a power cut.
    #[cfg(unix)]
    if let Some(dir) = file.parent() {
        // The new file is in its place already, so this is no reason to report a failure.
        if let Err(e) = std::fs::File::open(dir).and_then(|d| d.sync_all()) {
            tracing::warn!(error = %e, "the setting of the alerts to NeroNet may not survive a power cut");
        }
    }
    Ok(())
}

#[derive(Serialize)]
struct Message<'a> {
    version: u32,
    server: &'a str,
    at: i64,
    open: Vec<Item<'a>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    ends: Option<Ends>,
}

/// Why no more lists come. A node that does not know the field ignores it.
#[derive(Debug, Clone, Copy, Serialize)]
#[serde(rename_all = "lowercase")]
enum Ends {
    /// The owner turned it off, or chose another node. The node forgets this server.
    Off,
    /// The server stops in order, for example for its backup. The node waits longer than usual.
    Stopped,
}

#[derive(Serialize)]
struct Item<'a> {
    code: &'static str,
    severity: &'static str,
    since: i64,
    subject: &'a str,
}

/// Fields not listed are ignored.
#[derive(Deserialize)]
struct AnswerLine {
    taken: bool,
    #[serde(default)]
    reason: String,
}

/// One line with everything that is open, the most important first.
fn message(
    setting: &Setting,
    alerts: &[Alert],
    at: i64,
    ends: Option<Ends>,
) -> io::Result<Vec<u8>> {
    let mut open: Vec<_> = alerts
        .iter()
        // Every configured dataset has an id.
        .filter_map(|a| Some((a, setting.subjects.get(&*a.dataset)?)))
        .collect();
    open.sort_by_key(|(a, _)| (std::cmp::Reverse(a.code.severity()), a.since));
    open.truncate(MAX_OPEN);
    let mut line = serde_json::to_vec(&Message {
        version: VERSION,
        server: &setting.server,
        at,
        open: open
            .into_iter()
            .map(|(a, subject)| Item {
                code: a.code.as_str(),
                severity: a.code.severity().as_str(),
                since: a.since.max(0),
                subject,
            })
            .collect(),
        ends,
    })?;
    line.push(b'\n');
    Ok(line)
}

#[cfg(unix)]
async fn connect(socket: &Path) -> io::Result<tokio::net::UnixStream> {
    tokio::net::UnixStream::connect(socket).await
}

#[cfg(not(unix))]
async fn connect(_: &Path) -> io::Result<tokio::io::DuplexStream> {
    Err(io::Error::from(io::ErrorKind::Unsupported))
}

/// One exchange with the node.
async fn send(socket: &Path, line: &[u8], most: Duration) -> Result<(), NotTaken> {
    let exchange = async {
        let mut stream = connect(socket).await?;
        // A node that refuses early may close before it has read everything; its answer counts.
        let written = stream.write_all(line).await;
        let mut answer = Vec::new();
        let mut reader = BufReader::new(stream.take(MAX_ANSWER_BYTES));
        let read = reader.read_until(b'\n', &mut answer).await;
        if answer.last() != Some(&b'\n') {
            written?;
            read?;
            return Err(NotTaken::Failed(
                "it closed the connection without an answer".to_owned(),
            ));
        }
        let answer: AnswerLine = serde_json::from_slice(&answer)
            .map_err(|_| NotTaken::Failed("its answer is not understood".to_owned()))?;
        if answer.taken {
            return Ok(());
        }
        let reason = answer.reason.escape_debug().take(MAX_REASON_CHARS);
        Err(NotTaken::Refused(reason.collect()))
    };
    tokio::time::timeout(most, exchange)
        .await
        .unwrap_or(Err(NotTaken::Slow))
}

/// The last attempt.
struct Sent {
    round: u64,
    alerts: Arc<[Alert]>,
    when: Instant,
    ok: bool,
}

/// What the task remembers.
#[derive(Default)]
struct Delivery {
    last: Option<Sent>,
    /// The setting with which this run began to send lists.
    told: Option<Setting>,
    /// The latest `at` that was sent. It never goes back: the node refuses a list that is older than the one
    /// before, and the wall clock may be set back.
    newest: i64,
    /// The last failure in the log: the round, what and when.
    logged: Option<(u64, std::mem::Discriminant<NotTaken>, Instant)>,
    /// The last goodbye that failed, by the round.
    left: Option<(u64, Instant)>,
}

async fn run(shared: Arc<Shared>, timing: Timing, stopped: oneshot::Receiver<()>) {
    let mut delivery = Delivery::default();
    tokio::select! {
        () = delivery.go_on(&shared, timing) => {}
        _ = stopped => {}
    }
    // Without a list of its own, this run has nothing to say.
    if let Some(told) = delivery.told.take() {
        let (alerts, _) = shared.open.look_at();
        let result = delivery
            .goodbye(&told, &told.socket, &alerts, Ends::Stopped, timing)
            .await;
        if let Err(e) = result {
            tracing::info!(reason = %e, "NeroNet could not be told that this server stops");
        }
    }
}

impl Delivery {
    async fn goodbye(
        &mut self,
        setting: &Setting,
        socket: &Path,
        alerts: &[Alert],
        ends: Ends,
        timing: Timing,
    ) -> Result<(), NotTaken> {
        // Newer than a list that may still be on its way, which would cancel this.
        self.newest = unix_time(SystemTime::now()).max(self.newest.saturating_add(1));
        let line = message(setting, alerts, self.newest, Some(ends))?;
        send(socket, &line, timing.goodbye).await
    }

    /// Tells the node that was left, and again until it takes it.
    async fn leave(&mut self, shared: &Arc<Shared>, setting: &Setting, round: u64, timing: Timing) {
        let Some(socket) = &setting.leaving else {
            return;
        };
        let tried = self.left.filter(|(r, _)| *r == round);
        if tried.is_some_and(|(_, when)| when.elapsed() < timing.every) {
            return;
        }
        let result = self.goodbye(setting, socket, &[], Ends::Off, timing).await;
        self.left = Some((round, Instant::now()));
        match &result {
            Ok(()) => shared.left(socket),
            Err(e) if tried.is_none() => tracing::warn!(
                error = %e,
                "NeroNet could not be told that no more alerts come; trying again"
            ),
            Err(_) => {}
        }
        if !setting.on {
            shared.note(round, Some(&result));
        }
    }

    /// Never returns.
    async fn go_on(&mut self, shared: &Arc<Shared>, timing: Timing) {
        let mut changed = shared.progress.subscribe();
        let mut read: Option<Instant> = None;
        let mut seen = (0, Instant::now());
        loop {
            // The disk may hang; the server does not wait for it.
            let unread = matches!(*shared.held(), Held::Unread(_));
            if unread && read.is_none_or(|r| r.elapsed() >= timing.every) {
                let reader = Arc::clone(shared);
                let why = tokio::task::spawn_blocking(move || reader.read_now()).await;
                if let (None, Ok(Some(why))) = (read, why) {
                    tracing::error!(
                        error = %why,
                        "cannot read whether alerts go to NeroNet, so they do not; trying again. To choose \
                         again: sudo nerofs alerts neronet on"
                    );
                }
                read = Some(Instant::now());
            }
            shared
                .looked
                .send_if_modified(|done| !std::mem::replace(done, true));
            // A new setting is tried at once.
            let _ = tokio::time::timeout(timing.look, changed.changed()).await;
            let round = changed.borrow_and_update().round;
            let setting = shared.setting();
            let look = shared.open.look_at();
            if look.1 != seen.0 {
                seen = (look.1, Instant::now());
            }
            if let Some(setting) = &setting {
                self.leave(shared, setting, round, timing).await;
            }
            let Some(setting) = setting.filter(|s| s.on) else {
                shared.note(round, None);
                (self.last, self.told) = (None, None);
                continue;
            };
            // Silence is right then: the node says that this server no longer answers.
            if seen.1.elapsed() > timing.stale {
                let nobody = Err(NotTaken::NobodyLooks);
                shared.note(round, Some(&nobody));
                self.log(round, &nobody, timing);
                (self.last, self.told) = (None, None);
                continue;
            }
            let (alerts, at) = look;
            if at == 0 {
                continue;
            }
            let due = self.last.as_ref().is_none_or(|s| {
                let pause = if s.ok { timing.every } else { timing.retry };
                s.round != round || (s.ok && s.alerts != alerts) || s.when.elapsed() >= pause
            });
            if !due {
                continue;
            }
            self.newest = at.max(self.newest);
            // It may get the list without a word.
            self.told = Some(setting.clone());
            // The owner does not wait for an attempt with the setting of before.
            let mut other = changed.clone();
            let result = match message(&setting, &alerts, self.newest, None) {
                Ok(line) => tokio::select! {
                    result = send(&setting.socket, &line, timing.exchange) => Some(result),
                    _ = other.changed() => None,
                },
                Err(e) => Some(Err(NotTaken::Failed(e.to_string()))),
            };
            let Some(result) = result else {
                self.last = None;
                continue;
            };
            shared.note(round, Some(&result));
            self.log(round, &result, timing);
            self.last = Some(Sent {
                round,
                alerts,
                when: Instant::now(),
                ok: result.is_ok(),
            });
        }
    }

    /// The beginning and the end of a failure, and another reason now and then.
    fn log(&mut self, round: u64, result: &Result<(), NotTaken>, timing: Timing) {
        let same_round = self.last.as_ref().is_some_and(|s| s.round == round);
        let was_ok = same_round && self.last.as_ref().is_some_and(|s| s.ok);
        let Err(e) = result else {
            if !was_ok {
                tracing::info!("the alerts reach NeroNet");
            }
            return;
        };
        let kind = std::mem::discriminant(e);
        let first = same_round && was_ok;
        let other = self.logged.is_none_or(|(r, k, when)| {
            r != round || (k != kind && when.elapsed() >= timing.log_again)
        });
        if !first && !other {
            return;
        }
        self.logged = Some((round, kind, Instant::now()));
        if *e == NotTaken::NoNode {
            // It is not set up yet, or is starting.
            tracing::info!("no NeroNet node takes the alerts now; trying again");
        } else {
            tracing::warn!(error = %e, "the alerts do not reach NeroNet; trying again");
        }
    }
}

#[cfg(all(test, unix))]
#[allow(
    clippy::unwrap_used,
    clippy::panic,
    reason = "a failure is a failed test"
)]
mod tests {
    use serde_json::{Value, json};
    use tokio::net::{UnixListener, UnixStream};

    use super::*;
    use crate::alerts::AlertCode;

    fn kind<T>(r: io::Result<T>) -> Option<io::ErrorKind> {
        r.err().map(|e| e.kind())
    }

    const FAST: Timing = Timing {
        look: Duration::from_millis(5),
        every: Duration::from_millis(300),
        retry: Duration::from_millis(40),
        exchange: Duration::from_millis(400),
        goodbye: Duration::from_millis(400),
        log_again: Duration::ZERO,
        stale: Duration::from_secs(30),
    };
    const LONG: Duration = Duration::from_secs(10);
    const TAKEN: &str = "{\"taken\":true,\"later\":1}\n";

    struct Rig {
        dir: tempfile::TempDir,
        open: OpenAlerts,
        alerts: NeroNetAlerts,
        _task: NeroNetTask,
    }

    fn alert(code: AlertCode, dataset: &str, since: i64) -> Alert {
        Alert {
            code,
            dataset: dataset.into(),
            dataset_id: None,
            since,
        }
    }

    fn start(dir: &Path, open: &OpenAlerts, timing: Timing) -> (NeroNetAlerts, NeroNetTask) {
        let names = vec!["family".to_owned(), "work".to_owned()];
        NeroNetAlerts::with_timing(Some(dir), names, open.clone(), timing)
    }

    fn rig(timing: Timing) -> Rig {
        let dir = tempfile::tempdir().unwrap();
        let open = OpenAlerts::default();
        open.set(Vec::new(), 1000);
        let (alerts, task) = start(dir.path(), &open, timing);
        Rig {
            dir,
            open,
            alerts,
            _task: task,
        }
    }

    impl Rig {
        fn socket(&self) -> PathBuf {
            self.dir.path().join("node.sock")
        }

        fn node(&self) -> UnixListener {
            let _ = std::fs::remove_file(self.socket());
            UnixListener::bind(self.socket()).unwrap()
        }
    }

    /// The next list, and the connection to answer on.
    async fn next(node: &UnixListener) -> (Value, UnixStream) {
        let (mut stream, _) = tokio::time::timeout(LONG, node.accept())
            .await
            .unwrap()
            .unwrap();
        let mut line = String::new();
        let mut reader = BufReader::new(&mut stream);
        reader.read_line(&mut line).await.unwrap();
        assert!(line.ends_with('\n') && line.len() <= 64 * 1024);
        (serde_json::from_str(&line).unwrap(), stream)
    }

    async fn take(node: &UnixListener) -> Value {
        let (list, mut stream) = next(node).await;
        stream.write_all(TAKEN.as_bytes()).await.unwrap();
        list
    }

    async fn nothing_comes(node: &UnixListener, most: Duration) {
        assert!(tokio::time::timeout(most, node.accept()).await.is_err());
    }

    /// Waits until the state is as `good` wants it.
    async fn until(alerts: &NeroNetAlerts, good: impl Fn(&NeroNetState) -> bool) -> NeroNetState {
        let end = Instant::now() + LONG;
        loop {
            let state = alerts.state();
            if good(&state) {
                return state;
            }
            assert!(Instant::now() < end, "{state:?}");
            tokio::time::sleep(Duration::from_millis(2)).await;
        }
    }

    #[tokio::test]
    async fn the_whole_list_goes_at_each_change_and_again_without_one() {
        let rig = rig(FAST);
        let node = rig.node();
        rig.open
            .set(vec![alert(AlertCode::DiskLow, "work", 7)], 1000);
        nothing_comes(&node, Duration::from_millis(100)).await;
        assert!(!rig.alerts.state().on, "off until somebody turns it on");

        rig.alerts.turn_on(Some(&rig.socket())).unwrap();
        let first = take(&node).await;
        let state = until(&rig.alerts, |s| s.taken_at.is_some()).await;
        let id = |name: &str| {
            let found = state.subjects.iter().find(|(n, _)| n == name);
            found.unwrap().1.clone()
        };
        assert_eq!(
            first,
            json!({"version": 1, "server": state.server.clone().unwrap(), "at": 1000, "open": [
                {"code": "disk-low", "severity": "warning", "since": 7, "subject": id("work")}
            ]})
        );
        assert_ne!(id("work"), id("family"));

        // A new look with the same result waits for its time.
        rig.open
            .set(vec![alert(AlertCode::DiskLow, "work", 7)], 1015);
        nothing_comes(&node, FAST.every / 3).await;
        assert_eq!(take(&node).await["at"], 1015);

        // A change does not. The most important comes first.
        rig.open.set(
            vec![
                alert(AlertCode::BackupUnknown, "family", 1),
                alert(AlertCode::DiskFull, "work", 9),
            ],
            1030,
        );
        let list = take(&node).await;
        assert_eq!(list["open"][0]["code"], "disk-full");
        assert_eq!(list["open"][1]["severity"], "notice");
        rig.open.set(Vec::new(), 1045);
        assert_eq!(take(&node).await["open"], json!([]));

        rig.open
            .set(vec![alert(AlertCode::DiskFull, "work", 9)], 1060);
        take(&node).await;
        rig.alerts.turn_off().unwrap();
        let list = take(&node).await;
        assert_eq!((&list["ends"], &list["open"]), (&json!("off"), &json!([])));
        assert!(list["at"].as_i64() > Some(1060));
        let state = rig.alerts.tried(LONG).await;
        assert!(!state.on && state.taken_at.is_some() && state.problem.is_none());
        nothing_comes(&node, FAST.every * 2).await;
        // Nobody is left to be told.
        rig.alerts.turn_off().unwrap();
        assert_eq!(rig.alerts.tried(LONG).await.taken_at, None);
        nothing_comes(&node, FAST.look * 10).await;
    }

    /// The nightly backup stops the server.
    #[tokio::test]
    async fn the_node_hears_of_an_orderly_stop_and_of_a_move() {
        let Rig {
            dir,
            open,
            alerts,
            _task: task,
        } = rig(FAST);
        let bind = |name: &str| UnixListener::bind(dir.path().join(name)).unwrap();
        let (old, new) = (bind("old"), bind("new"));
        alerts.turn_on(Some(&dir.path().join("old"))).unwrap();
        take(&old).await;
        alerts.turn_on(Some(&dir.path().join("new"))).unwrap();
        assert_eq!(take(&old).await["ends"], "off");
        assert_eq!(take(&new).await.get("ends"), None);
        nothing_comes(&old, FAST.every).await;
        open.set(vec![alert(AlertCode::DiskLow, "work", 7)], 1015);
        while take(&new).await["open"] == json!([]) {}
        let (list, ()) = tokio::join!(
            async {
                loop {
                    let list = take(&new).await;
                    if list.get("ends").is_some() {
                        return list;
                    }
                }
            },
            task.stop()
        );
        assert_eq!(list["ends"], "stopped");
        assert_eq!(list["open"][0]["code"], "disk-low");
        nothing_comes(&new, FAST.every * 2).await;

        // A node that is away when it is left is told later, even by the next run.
        let (alerts, task) = start(dir.path(), &open, FAST);
        let at = take(&new).await["at"].as_i64();
        std::fs::rename(dir.path().join("new"), dir.path().join("away")).unwrap();
        alerts.turn_on(Some(&dir.path().join("old"))).unwrap();
        take(&old).await;
        let state = until(&alerts, |s| s.taken_at.is_some()).await;
        assert_eq!(state.leaving, Some(dir.path().join("new")));
        drop(task);
        std::fs::rename(dir.path().join("away"), dir.path().join("new")).unwrap();
        let (alerts, task) = start(dir.path(), &open, FAST);
        let list = take(&new).await;
        assert_eq!(list["ends"], "off");
        assert!(list["at"].as_i64() > at);
        // And the next list, to whichever node, is not older.
        assert!(take(&old).await["at"].as_i64() >= list["at"].as_i64());
        until(&alerts, |s| s.leaving.is_none()).await;
        drop(task);

        // A node that hangs does not hold up the stop.
        let (_alerts, task) = start(dir.path(), &open, FAST);
        take(&old).await;
        let begin = Instant::now();
        task.stop().await;
        assert!(begin.elapsed() < Duration::from_secs(5));
    }

    #[tokio::test]
    async fn the_choice_and_the_ids_survive_a_restart() {
        let first = rig(FAST);
        let node = first.node();
        first.alerts.turn_on(Some(&first.socket())).unwrap();
        let before = take(&node).await;
        until(&first.alerts, |s| s.taken_at.is_some()).await;
        let state = first.alerts.state();
        let Rig {
            dir, open, _task, ..
        } = first;
        // Otherwise it stays, and says its list again while nothing may come.
        drop(_task);

        let (alerts, task) = start(dir.path(), &open, FAST);
        assert_eq!(take(&node).await["server"], before["server"]);
        assert_eq!(alerts.state().subjects, state.subjects);
        alerts.turn_off().unwrap();
        assert_eq!(take(&node).await["ends"], "off");
        // Until this is in the file, the next run would say it again.
        let file = dir.path().join("state/alerts-neronet.json");
        while std::fs::read_to_string(&file).unwrap().contains("leaving") {
            tokio::time::sleep(FAST.look).await;
        }
        drop(task);

        let (alerts, _task) = start(dir.path(), &open, FAST);
        assert!(!alerts.state().on);
        nothing_comes(&node, Duration::from_millis(100)).await;
        // The same server for NeroNet, not a second one.
        alerts.turn_on(None).unwrap();
        assert_eq!(take(&node).await["server"], before["server"]);
        use std::os::unix::fs::PermissionsExt;
        let mode = std::fs::metadata(file).unwrap().permissions().mode();
        assert_eq!(mode & 0o777, 0o600);
    }

    #[tokio::test]
    async fn a_bad_answer_is_a_failure_and_is_tried_again() {
        let rig = rig(FAST);
        rig.alerts.turn_on(Some(&rig.socket())).unwrap();
        let state = rig.alerts.tried(LONG).await;
        assert_eq!(state.problem, Some(NotTaken::NoNode));

        let node = rig.node();
        let long = "x".repeat(10_000);
        let refusal = |why: &str| format!("{{\"taken\":false,\"reason\":\"{why}\"}}\n");
        let failed = |why: &str| NotTaken::Failed(why.to_owned());
        let odd = || failed("its answer is not understood");
        for (answer, problem) in [
            (refusal("bad id"), NotTaken::Refused("bad id".to_owned())),
            (
                refusal("\\u001b[2J"),
                NotTaken::Refused("\\u{1b}[2J".to_owned()),
            ),
            (refusal(&long[..3000]), NotTaken::Refused("x".repeat(200))),
            (
                "{\"taken\":false}\n".to_owned(),
                NotTaken::Refused(String::new()),
            ),
            ("yes\n".to_owned(), odd()),
            ("{\"taken\":1}\n".to_owned(), odd()),
            (
                String::new(),
                failed("it closed the connection without an answer"),
            ),
        ] {
            let (_, mut stream) = next(&node).await;
            stream.write_all(answer.as_bytes()).await.unwrap();
            drop(stream);
            let state = until(&rig.alerts, |s| s.problem.as_ref() == Some(&problem)).await;
            assert_eq!(state.taken_at, None);
        }
        // More than an answer may have; the rest is not read.
        let (_, mut stream) = next(&node).await;
        let _ = stream.write_all(long.as_bytes()).await;
        until(&rig.alerts, |s| {
            matches!(&s.problem, Some(NotTaken::Failed(_)))
        })
        .await;
        drop(stream);
        // One that says nothing.
        let silent = next(&node).await;
        until(&rig.alerts, |s| s.problem == Some(NotTaken::Slow)).await;
        drop(silent);

        take(&node).await;
        let state = until(&rig.alerts, |s| s.taken_at.is_some()).await;
        assert_eq!(state.problem, None);
        assert_eq!(
            NotTaken::from(io::Error::from(io::ErrorKind::PermissionDenied)),
            NotTaken::Forbidden
        );
    }

    /// The node would refuse a list that seems older than the last.
    #[tokio::test]
    async fn a_clock_that_is_set_back_sends_no_older_list() {
        let rig = rig(FAST);
        let node = rig.node();
        rig.alerts.turn_on(Some(&rig.socket())).unwrap();
        assert_eq!(take(&node).await["at"], 1000);
        rig.open
            .set(vec![alert(AlertCode::DiskHangs, "work", -5)], 400);
        let list = take(&node).await;
        assert_eq!(
            (&list["at"], &list["open"][0]["since"]),
            (&json!(1000), &json!(0))
        );
    }

    /// An old list would say that all is well.
    #[tokio::test]
    async fn nothing_is_sent_when_nobody_looks() {
        let mut timing = FAST;
        timing.stale = Duration::from_millis(100);
        timing.every = Duration::from_millis(20);
        let rig = rig(timing);
        rig.open.set(Vec::new(), 0);
        let node = rig.node();
        rig.alerts.turn_on(Some(&rig.socket())).unwrap();
        until(&rig.alerts, |s| s.problem == Some(NotTaken::NobodyLooks)).await;
        nothing_comes(&node, timing.stale).await;
        rig.open.set(Vec::new(), 50);
        take(&node).await;
        // It goes on for a while with the same look, then it stops.
        while let Ok(accepted) = tokio::time::timeout(timing.stale * 2, node.accept()).await {
            let (mut stream, _) = accepted.unwrap();
            let _ = stream.write_all(TAKEN.as_bytes()).await;
        }
        assert_eq!(rig.alerts.state().problem, Some(NotTaken::NobodyLooks));
        // Turning it on again does not make the old list a new one. Only the goodbye may come.
        rig.alerts.turn_off().unwrap();
        assert_eq!(take(&node).await["ends"], "off");
        rig.alerts.turn_on(None).unwrap();
        nothing_comes(&node, timing.stale * 2).await;
        rig.open.set(Vec::new(), 65);
        let list = take(&node).await;
        assert!(list["at"].as_i64() > Some(65), "not older than the goodbye");
        assert_eq!(list.get("ends"), None);
    }

    /// An attempt that began before the owner changed the setting says nothing about the new one.
    #[tokio::test]
    async fn a_slow_attempt_does_not_answer_for_a_new_setting() {
        let mut timing = FAST;
        timing.exchange = LONG;
        let rig = rig(timing);
        let node = rig.node();
        rig.alerts.turn_on(Some(&rig.socket())).unwrap();
        let (_, mut slow) = next(&node).await;
        let gone = rig.dir.path().join("elsewhere.sock");
        rig.alerts.turn_on(Some(&gone)).unwrap();
        slow.write_all(TAKEN.as_bytes()).await.unwrap();
        let state = rig.alerts.tried(LONG).await;
        assert_eq!(state.problem, Some(NotTaken::NoNode));
        assert_eq!((state.taken_at, state.socket), (None, Some(gone)));
    }

    #[tokio::test]
    async fn what_cannot_be_kept_is_not_turned_on() {
        let (alerts, _task) = NeroNetAlerts::start(None, Vec::new(), OpenAlerts::default());
        assert_eq!(
            kind(alerts.turn_on(Some(Path::new("/run/x")))),
            Some(io::ErrorKind::Unsupported)
        );
        assert!(alerts.turn_off().is_ok() && !alerts.state().on);

        let rig = rig(FAST);
        let long = format!("/{}", "a".repeat(MAX_SOCKET_PATH_BYTES));
        for bad in ["run/x", "", &long] {
            assert_eq!(
                kind(rig.alerts.turn_on(Some(Path::new(bad)))),
                Some(io::ErrorKind::InvalidInput)
            );
        }
        let node = rig.node();
        rig.alerts.turn_on(Some(&rig.socket())).unwrap();
        take(&node).await;
        // Something in the way of the file: it stays on.
        let blocked = rig.dir.path().join("state/alerts-neronet.new");
        std::fs::create_dir(&blocked).unwrap();
        assert!(rig.alerts.turn_off().is_err());
        assert!(rig.alerts.state().on);
        std::fs::remove_dir(blocked).unwrap();

        // A damaged file counts as off, and can be replaced.
        let good = std::fs::read_to_string(rig.dir.path().join("state/alerts-neronet.json"));
        let good = good.unwrap();
        for bad in [
            "",
            "{}",
            &good[..good.len() - 1],
            &good.replace("\"on\"", "\"more\":1,\"on\""),
            &good.replace("\"server\":\"", "\"server\":\"/"),
            &good.replace(rig.dir.path().to_str().unwrap(), "relative"),
        ] {
            let other = tempfile::tempdir().unwrap();
            std::fs::create_dir(other.path().join("state")).unwrap();
            std::fs::write(other.path().join("state/alerts-neronet.json"), bad).unwrap();
            let (alerts, _task) = start(other.path(), &rig.open, FAST);
            let unread = |s: &NeroNetState| match &s.problem {
                Some(NotTaken::Unread(why)) => !why.contains("being read"),
                _ => false,
            };
            assert_eq!(until(&alerts, unread).await.socket, None, "{bad}");
            // Good again by itself: it is read again.
            if bad.is_empty() {
                let file = other.path().join("state/alerts-neronet.json");
                std::fs::write(&file, &good).unwrap();
                until(&alerts, |s| s.on).await;
                continue;
            }
            // "Off" is kept too: what could not be read does not turn it on again.
            alerts.turn_off().unwrap();
            assert_eq!(alerts.state().problem, None);
            let state = other.path().join("state");
            assert!(!state.join("alerts-neronet.json").exists());
            let kept = std::fs::read_to_string(state.join("alerts-neronet.unreadable"));
            assert_eq!(kept.unwrap(), bad);
            alerts.turn_on(Some(&rig.socket())).unwrap();
            assert!(alerts.state().on);
        }
    }

    /// Whoever asks right after the start gets the setting, not that it is still being read. A disk that hangs
    /// does not keep them for ever.
    #[tokio::test]
    async fn a_question_right_after_the_start_waits_for_the_setting() {
        let dir = tempfile::tempdir().unwrap();
        let (alerts, _task) = start(dir.path(), &OpenAlerts::default(), FAST);
        // As long as this is held, the file is not read: a slow disk.
        let (hold, held) = (std::sync::mpsc::channel::<()>(), std::sync::mpsc::channel());
        let shared = Arc::clone(&alerts.0);
        let disk = std::thread::spawn(move || {
            let _one = shared.one_change();
            held.0.send(()).unwrap();
            let _ = hold.1.recv();
        });
        held.1.recv().unwrap();
        let state = alerts.known(Duration::from_millis(50)).await;
        assert!(matches!(state.problem, Some(NotTaken::Unread(why)) if why.contains("being read")));

        let asked = alerts.clone();
        let answer = tokio::spawn(async move { asked.known(LONG).await });
        tokio::time::sleep(Duration::from_millis(50)).await;
        assert!(!answer.is_finished());
        drop(hold.0);
        let state = answer.await.unwrap();
        assert_eq!((state.on, state.problem), (false, None));
        disk.join().unwrap();
    }

    /// The limits that the node checks: what breaks them would be refused as a whole.
    #[test]
    fn every_list_is_within_the_limits_of_the_node() {
        let codes = [
            AlertCode::DatasetClosed,
            AlertCode::DatasetReadOnly,
            AlertCode::DatasetNewerFormat,
            AlertCode::NewFilesRefused,
            AlertCode::DiskHangs,
            AlertCode::DiskErrors,
            AlertCode::DiskFull,
            AlertCode::DiskLow,
            AlertCode::BackupLate,
            AlertCode::BackupIncomplete,
            AlertCode::BackupUnknown,
            AlertCode::SnapshotsStopped,
            AlertCode::KeyCopyFailed,
            AlertCode::AuditBroken,
            AlertCode::AuditStopsChanges,
            AlertCode::AuditDamaged,
            AlertCode::AuditShort,
            AlertCode::AuditCrowded,
            AlertCode::DiskWorn,
            AlertCode::DamageFound,
            AlertCode::RepairStopped,
            AlertCode::CheckLate,
            AlertCode::DamageRepaired,
            AlertCode::StoreUnreachable,
            AlertCode::ManyChanges,
            AlertCode::LimitNear,
            AlertCode::LimitGap,
        ];
        let names: Vec<_> = (0..60).map(|n| format!("set-{n}")).collect();
        let mut setting = Setting {
            on: true,
            socket: "/run/x".into(),
            server: new_id().unwrap(),
            subjects: BTreeMap::new(),
            leaving: None,
        };
        assert!(setting.name_all(&names).unwrap());
        assert!(!setting.name_all(&names).unwrap());
        let all: Vec<_> = names
            .iter()
            .flat_map(|n| codes.map(|c| alert(c, n, i64::MAX)))
            .collect();
        let line = message(&setting, &all, i64::MAX, Some(Ends::Stopped)).unwrap();
        assert!(line.len() <= 64 * 1024, "{}", line.len());
        assert_eq!(line.iter().filter(|b| **b == b'\n').count(), 1);
        let list: Value = serde_json::from_slice(&line).unwrap();
        let open = list["open"].as_array().unwrap();
        assert_eq!(open.len(), MAX_OPEN);
        assert!(open.iter().all(|o| o["severity"] == "urgent"));
        for code in codes.map(AlertCode::as_str) {
            assert!((1..=48).contains(&code.len()));
            let good = |b: u8| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-';
            assert!(code.bytes().all(good));
        }
        for id in setting.subjects.values().chain([&setting.server]) {
            assert!(is_id(id));
        }
    }
}
