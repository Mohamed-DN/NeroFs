// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Mohamed-DN and NeroFS contributors
// Additional permission under AGPL-3.0 section 7: NeroFS Plugin Exception 1.0 (LICENSE-EXCEPTION.md)

//! The open alerts for the NeroNet node on this host (`plan/phase-3/ALERTS.md`, section 5), which can
//! bring them to a phone. Off until the owner turns it on.
//!
//! One task connects to the node's socket, sends the whole list as one line and reads one line back.
//! Codes, times and ids made for this purpose leave the server; names, paths and the ids of datasets do
//! not. The answer can only say "taken" or "not taken". Nothing here waits for a dataset.

use std::collections::BTreeMap;
use std::io;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::{Duration, SystemTime};

use nerofs_core::rand::{OsRng, Rng};
use serde::{Deserialize, Serialize};
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::sync::watch;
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
    /// If nobody has looked at the datasets for this long, the list is worth nothing and is not sent.
    stale: Duration,
}

const TIMING: Timing = Timing {
    look: Duration::from_secs(1),
    every: Duration::from_secs(60),
    retry: Duration::from_secs(15),
    exchange: Duration::from_secs(5),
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
        if !ids.into_iter().all(|id| is_id(id)) || socket_problem(&setting.socket).is_some() {
            return Err(io::Error::other("it does not hold a valid setting"));
        }
        Ok(setting)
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
}

impl std::fmt::Display for NotTaken {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::NoNode => f.write_str("no NeroNet node listens on the socket"),
            Self::Forbidden => f.write_str("the server may not use the socket"),
            Self::Slow => f.write_str("the NeroNet node did not answer in time"),
            Self::Refused(why) => write!(f, "the NeroNet node refused the list: {why}"),
            Self::Failed(why) => write!(f, "the exchange with the NeroNet node failed: {why}"),
        }
    }
}

impl From<io::Error> for NotTaken {
    fn from(e: io::Error) -> Self {
        match e.kind() {
            io::ErrorKind::NotFound | io::ErrorKind::ConnectionRefused => Self::NoNode,
            io::ErrorKind::PermissionDenied => Self::Forbidden,
            io::ErrorKind::TimedOut => Self::Slow,
            _ => Self::Failed(e.to_string()),
        }
    }
}

/// How it goes, since it was turned on or the server started.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
struct Progress {
    /// Changes with every setting, so that an old attempt is not taken for a new one.
    round: u64,
    /// When a list was last taken, by the wall clock.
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
    /// When a list was last taken, in seconds since 1970.
    pub taken_at: Option<i64>,
    /// Why the last attempt failed.
    pub problem: Option<NotTaken>,
}

struct Shared {
    /// `None` if the server has no directory of its own; then it cannot be turned on.
    file: Option<PathBuf>,
    datasets: Vec<String>,
    open: OpenAlerts,
    /// `None` if it was never turned on.
    setting: Mutex<Option<Setting>>,
    /// One change of the setting at a time.
    changing: Mutex<()>,
    progress: watch::Sender<Progress>,
}

impl Shared {
    fn setting(&self) -> MutexGuard<'_, Option<Setting>> {
        self.setting.lock().unwrap_or_else(PoisonError::into_inner)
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
pub struct NeroNetTask(JoinHandle<()>);

impl Drop for NeroNetTask {
    fn drop(&mut self) {
        self.0.abort();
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
        let loaded = file.as_deref().map(Setting::load);
        let mut setting = match loaded {
            Some(Ok(setting)) => Some(setting),
            Some(Err(e)) if e.kind() != io::ErrorKind::NotFound => {
                tracing::error!(
                    error = %e,
                    "cannot read whether alerts go to NeroNet, so they do not; turn it on again: \
                     sudo nerofs alerts neronet on"
                );
                None
            }
            _ => None,
        };
        // A dataset that is new since then.
        if let (Some(setting), Some(file)) = (&mut setting, &file)
            && let Err(e) = setting
                .name_all(&datasets)
                .and_then(|new| if new { store(file, setting) } else { Ok(()) })
        {
            tracing::warn!(error = %e, "cannot save the ids for NeroNet; they change with a restart");
        }
        let shared = Arc::new(Shared {
            file,
            datasets,
            open,
            setting: Mutex::new(setting),
            changing: Mutex::new(()),
            progress: watch::channel(Progress::default()).0,
        });
        let task = tokio::spawn(run(Arc::clone(&shared), timing));
        (Self(shared), NeroNetTask(task))
    }

    /// Turns it on, with the node's `socket`. Waits for the disk of the server's own directory.
    ///
    /// # Errors
    ///
    /// `InvalidInput` for a path that no socket can have; `Unsupported` if the server has no directory of
    /// its own; errors of the disk. Then everything is as before.
    pub fn turn_on(&self, socket: &Path) -> io::Result<()> {
        if let Some(problem) = socket_problem(socket) {
            return Err(io::Error::new(io::ErrorKind::InvalidInput, problem));
        }
        self.change(|old| {
            let mut setting = match old {
                Some(old) => old,
                None => Setting {
                    on: true,
                    socket: PathBuf::new(),
                    server: new_id()?,
                    subjects: BTreeMap::new(),
                },
            };
            setting.on = true;
            socket.clone_into(&mut setting.socket);
            setting.name_all(&self.0.datasets)?;
            Ok(Some(setting))
        })
    }

    /// Turns it off. The ids stay, so that turning it on again makes no new server for NeroNet.
    ///
    /// # Errors
    ///
    /// Errors of the disk; then it is still on.
    pub fn turn_off(&self) -> io::Result<()> {
        self.change(|old| Ok(old.map(|old| Setting { on: false, ..old })))
    }

    fn change(
        &self,
        f: impl FnOnce(Option<Setting>) -> io::Result<Option<Setting>>,
    ) -> io::Result<()> {
        let shared = &*self.0;
        let _one = shared
            .changing
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        let old = shared.setting().clone();
        let new = f(old)?;
        if let Some(setting) = &new {
            let file = shared.file.as_deref().ok_or_else(|| {
                io::Error::new(
                    io::ErrorKind::Unsupported,
                    "the server has no directory to remember the setting in",
                )
            })?;
            store(file, setting)?;
        }
        *shared.setting() = new;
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
        let setting = self.0.setting().clone();
        let progress = self.0.progress.borrow().clone();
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
            problem: progress.problem,
        }
    }

    /// As [`Self::state`], after the first attempt with the present setting or after `most`.
    pub async fn tried(&self, most: Duration) -> NeroNetState {
        let mut progress = self.0.progress.subscribe();
        let tried = progress.wait_for(|p| p.taken_at.is_some() || p.problem.is_some());
        let _ = tokio::time::timeout(most, tried).await;
        self.state()
    }
}

fn store(file: &Path, setting: &Setting) -> io::Result<()> {
    save(file, &serde_json::to_vec(setting)?)
}

#[derive(Serialize)]
struct Message<'a> {
    version: u32,
    server: &'a str,
    at: i64,
    open: Vec<Item<'a>>,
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
fn message(setting: &Setting, alerts: &[Alert], at: i64) -> io::Result<Vec<u8>> {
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

async fn run(shared: Arc<Shared>, timing: Timing) {
    let mut changed = shared.progress.subscribe();
    let mut last: Option<Sent> = None;
    // The node refuses a list that is older than the one before, and the wall clock may be set back.
    let mut newest = 0;
    let mut seen = (0, Instant::now());
    loop {
        // A new setting is tried at once.
        let _ = tokio::time::timeout(timing.look, changed.changed()).await;
        let round = changed.borrow_and_update().round;
        let Some(setting) = shared.setting().clone().filter(|s| s.on) else {
            last = None;
            continue;
        };
        let (alerts, at) = shared.open.look_at();
        if at != seen.0 {
            seen = (at, Instant::now());
        }
        // Silence is right then: the node says that this server no longer answers.
        if at == 0 || seen.1.elapsed() > timing.stale {
            continue;
        }
        let due = last.as_ref().is_none_or(|s| {
            let pause = if s.ok { timing.every } else { timing.retry };
            s.round != round || (s.ok && s.alerts != alerts) || s.when.elapsed() >= pause
        });
        if !due {
            continue;
        }
        newest = at.max(newest);
        let result = match message(&setting, &alerts, newest) {
            Ok(line) => send(&setting.socket, &line, timing.exchange).await,
            Err(e) => Err(NotTaken::Failed(e.to_string())),
        };
        let before = last.replace(Sent {
            round,
            alerts,
            when: Instant::now(),
            ok: result.is_ok(),
        });
        shared.progress.send_if_modified(|p| {
            // The owner changed something meanwhile; this attempt says nothing about that.
            if p.round != round {
                return false;
            }
            match &result {
                Ok(()) => {
                    p.taken_at = Some(unix_time(SystemTime::now()));
                    p.problem = None;
                }
                Err(e) => p.problem = Some(e.clone()),
            }
            true
        });
        let was_ok = before.filter(|s| s.round == round).map(|s| s.ok);
        match result {
            // A node that is not set up yet, or is starting.
            Err(NotTaken::NoNode) if was_ok != Some(false) => {
                tracing::info!("no NeroNet node takes the alerts now; trying again");
            }
            Err(e) if was_ok != Some(false) => {
                tracing::warn!(error = %e, "the alerts do not reach NeroNet; trying again");
            }
            Ok(()) if was_ok != Some(true) => tracing::info!("the alerts reach NeroNet"),
            _ => {}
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

    const FAST: Timing = Timing {
        look: Duration::from_millis(5),
        every: Duration::from_millis(300),
        retry: Duration::from_millis(40),
        exchange: Duration::from_millis(400),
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

        rig.alerts.turn_on(&rig.socket()).unwrap();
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

        rig.alerts.turn_off().unwrap();
        nothing_comes(&node, FAST.every * 2).await;
    }

    #[tokio::test]
    async fn the_choice_and_the_ids_survive_a_restart() {
        let first = rig(FAST);
        let node = first.node();
        first.alerts.turn_on(&first.socket()).unwrap();
        let before = take(&node).await;
        let state = first.alerts.state();
        let Rig { dir, open, .. } = first;

        let (alerts, task) = start(dir.path(), &open, FAST);
        assert_eq!(take(&node).await["server"], before["server"]);
        assert_eq!(alerts.state().subjects, state.subjects);
        alerts.turn_off().unwrap();
        drop(task);

        let (alerts, _task) = start(dir.path(), &open, FAST);
        assert!(!alerts.state().on);
        nothing_comes(&node, Duration::from_millis(100)).await;
        // The same server for NeroNet, not a second one.
        alerts.turn_on(&dir.path().join("node.sock")).unwrap();
        assert_eq!(take(&node).await["server"], before["server"]);
        use std::os::unix::fs::PermissionsExt;
        let file = dir.path().join("state/alerts-neronet.json");
        let mode = std::fs::metadata(file).unwrap().permissions().mode();
        assert_eq!(mode & 0o777, 0o600);
    }

    #[tokio::test]
    async fn a_bad_answer_is_a_failure_and_is_tried_again() {
        let rig = rig(FAST);
        rig.alerts.turn_on(&rig.socket()).unwrap();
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
        rig.alerts.turn_on(&rig.socket()).unwrap();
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
        rig.alerts.turn_on(&rig.socket()).unwrap();
        nothing_comes(&node, timing.stale * 2).await;
        rig.open.set(Vec::new(), 50);
        take(&node).await;
        // It goes on for a while with the same look, then it stops.
        while let Ok(accepted) = tokio::time::timeout(timing.stale * 2, node.accept()).await {
            let (mut stream, _) = accepted.unwrap();
            let _ = stream.write_all(TAKEN.as_bytes()).await;
        }
        rig.open.set(Vec::new(), 65);
        assert_eq!(take(&node).await["at"], 65);
    }

    /// An attempt that began before the owner changed the setting says nothing about the new one.
    #[tokio::test]
    async fn a_slow_attempt_does_not_answer_for_a_new_setting() {
        let mut timing = FAST;
        timing.exchange = LONG;
        let rig = rig(timing);
        let node = rig.node();
        rig.alerts.turn_on(&rig.socket()).unwrap();
        let (_, mut slow) = next(&node).await;
        let gone = rig.dir.path().join("elsewhere.sock");
        rig.alerts.turn_on(&gone).unwrap();
        slow.write_all(TAKEN.as_bytes()).await.unwrap();
        let state = rig.alerts.tried(LONG).await;
        assert_eq!(state.problem, Some(NotTaken::NoNode));
        assert_eq!((state.taken_at, state.socket), (None, Some(gone)));
    }

    #[tokio::test]
    async fn what_cannot_be_kept_is_not_turned_on() {
        let kind = |r: io::Result<()>| r.unwrap_err().kind();
        let (alerts, _task) = NeroNetAlerts::start(None, Vec::new(), OpenAlerts::default());
        assert_eq!(
            kind(alerts.turn_on(Path::new("/run/x"))),
            io::ErrorKind::Unsupported
        );
        assert!(alerts.turn_off().is_ok() && !alerts.state().on);

        let rig = rig(FAST);
        let long = format!("/{}", "a".repeat(MAX_SOCKET_PATH_BYTES));
        for bad in ["run/x", "", &long] {
            assert_eq!(
                kind(rig.alerts.turn_on(Path::new(bad))),
                io::ErrorKind::InvalidInput
            );
        }
        let node = rig.node();
        rig.alerts.turn_on(&rig.socket()).unwrap();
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
            assert_eq!(alerts.state().socket, None, "{bad}");
            alerts.turn_on(&rig.socket()).unwrap();
            assert!(alerts.state().on);
        }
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
        ];
        let names: Vec<_> = (0..60).map(|n| format!("set-{n}")).collect();
        let mut setting = Setting {
            on: true,
            socket: "/run/x".into(),
            server: new_id().unwrap(),
            subjects: BTreeMap::new(),
        };
        assert!(setting.name_all(&names).unwrap());
        assert!(!setting.name_all(&names).unwrap());
        let all: Vec<_> = names
            .iter()
            .flat_map(|n| codes.map(|c| alert(c, n, i64::MAX)))
            .collect();
        let line = message(&setting, &all, i64::MAX).unwrap();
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
