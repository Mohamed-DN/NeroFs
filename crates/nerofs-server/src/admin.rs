// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Mohamed-DN and NeroFS contributors
// Additional permission under AGPL-3.0 section 7: NeroFS Plugin Exception 1.0 (LICENSE-EXCEPTION.md)

//! The local admin channel (ADR-0020, `plan/phase-3/WP-3A.2.md`): HTTP and JSON on a Unix socket.
//!
//! - The kernel says who is calling. Only uid 0 and the user running the server are served; nothing
//!   in a request can change that.
//! - Everything that touches a dataset runs on the blocking pool. The closure that does the work also
//!   owns the right to do it (one at a time for each dataset), the dataset and the last audit line, so
//!   a caller that leaves changes nothing.
//! - Work that may take long is a job: the answer comes at once, and the caller asks again.

mod audit;
mod my;
mod permissions;
mod recover;
mod story;

use std::collections::VecDeque;
use std::convert::Infallible;
use std::fmt::Write as _;
use std::panic::AssertUnwindSafe;
use std::path::{Path, PathBuf};
use std::str::FromStr;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, OnceLock, PoisonError, Weak};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use http_body_util::{BodyExt, Full, Limited};
use hyper::body::{Bytes as Body, Incoming};
use hyper::header::{self, HeaderValue};
use hyper::service::service_fn;
use hyper::{Method, Request, Response, StatusCode};
use hyper_util::rt::{TokioIo, TokioTimer};
use nerofs_api::audit::AuditVerify;
use nerofs_api::my::{MyFindRecover, MyJob, MyRecover};
use nerofs_api::{
    ApiError, BackupState, Bytes, ChangesOk, DatasetState, DatasetStatus, Difference, ErrorReply,
    Job, JobAction, JobResult, JobState, LimitsPatch, MAX_PAGE, NeroNetSetting, NeroNetSubject,
    NoOptions, Overview, Places, Problem, Quota, QuotaAccounting, QuotaChange, QuotaPage, Scrub,
    ScrubActivity as Activity, ScrubCheck, ScrubResult, ScrubStart, Share, ShareZone,
    SnapshotCreate, SnapshotDelete, SnapshotKeep, SnapshotList, SnapshotPlan, SnapshotRecover,
    Space, SpaceChange, SpaceCreate, SpaceLimit, SpaceWhich, Status, Subject, Usage,
};
use nerofs_core::audit::EventKind;
use nerofs_core::config::{Config, ExportConfig, Protocol};
use nerofs_core::rand::{OsRng, Rng};
use nerofs_core::{Error, ErrorKind, Result};
use nerofs_metadata::schema::{QuotaLimits, QuotaSubject, QuotaUsage};
use nerofs_nfs::SharedExports;
use nerofs_nfs::audit::LogLimiter;
use nerofs_vfs::FailureCause;
use nerofs_vfs::vfs::scrub::ScrubOutcome;
use nerofs_vfs::vfs::{MAX_LIVE_SNAPSHOTS, QuotaStatus, SnapshotOrigin, SnapshotRecord};
use serde::Serialize;
use serde::de::DeserializeOwned;
use tokio::net::{UnixListener, UnixStream};
use tokio::sync::{OwnedSemaphorePermit, Semaphore, watch};
use tokio::task::{JoinHandle, JoinSet};

use crate::admin_socket::{AdminSocket, server_uid};
use crate::alerts::{AlertCode, Facts, OpenAlerts, SNAPSHOTS_QUIET, SNAPSHOTS_SILENT, unix_time};
use crate::alerts_neronet::{NeroNetAlerts, NeroNetState, NotTaken};
use crate::datasets::{AdminDataset, FailedDataset, SnapshotsNow};
use crate::key_copies::KeyCopyState;
use crate::logging::AUDIT_TARGET;
use crate::metrics::cause_label;
use crate::scrub::{ScrubActivity, ScrubView, check_name};
use crate::server::wait_for_shutdown;
use crate::snapshots::SnapshotSample;
use crate::spaces::{SpaceError, Spaces, export_name};

/// Connections at one time.
const MAX_CONNECTIONS: usize = 16;
/// Connections above that number that still get an answer, which is "too busy".
const MAX_TURNED_AWAY: usize = 16;
/// Jobs that are remembered for each dataset, so that whoever started one finds its result even if
/// others started more.
const KEPT_JOBS: usize = 16;
/// Largest request head: the longest path, with each byte as `%XX`, and the rest.
const MAX_HEAD_BYTES: usize = 3 * nerofs_api::path::MAX_PATH + 4096;
/// Largest request body.
const MAX_BODY_BYTES: usize = 64 * 1024;
/// Time to send a head, and time to send a body.
const REQUEST_TIMEOUT: Duration = Duration::from_secs(10);
/// Time for a whole connection.
const EXCHANGE_TIMEOUT: Duration = Duration::from_secs(60);
/// How long `status` waits for the disks to say how much room they have.
const SPACE_TIMEOUT: Duration = Duration::from_secs(5);
/// How long a question about the alerts to NeroNet waits for the setting, which is read after the start.
const SETTING_WAIT: Duration = Duration::from_secs(3);
/// How long a change of the alerts to NeroNet waits for what comes of it. Telling the old node takes 2 s at
/// most, and the first list for the new one 5 s.
const FIRST_ATTEMPT: Duration = Duration::from_secs(8);
/// Time a connection gets to finish at shutdown, when no work is left.
const SHUTDOWN_GRACE: Duration = Duration::from_secs(1);
/// More pieces of work than can ever run at one time.
const MAX_WORK: u32 = 1024;
/// How long a reading waits for its turn.
const READ_TURN: Duration = Duration::from_secs(5);

/// Longest search through many files. Somebody waits for it, and gets what was found by then.
const SEARCH_TIME: Duration = Duration::from_secs(3);

/// The story of a folder is told so soon after it was asked for, with what is known by then: the web console waits
/// 6 seconds.
const STORY_TIME: Duration = Duration::from_secs(5);

/// Ends work on the blocking pool when nobody waits for it any more: hyper drops the request with its connection, and
/// that drops this.
struct EndsWithCaller(Arc<AtomicBool>);

impl EndsWithCaller {
    /// And what the work asks.
    fn new() -> (Self, Arc<AtomicBool>) {
        let is_gone = Arc::new(AtomicBool::new(false));
        (Self(Arc::clone(&is_gone)), is_gone)
    }
}

impl Drop for EndsWithCaller {
    fn drop(&mut self) {
        self.0.store(true, Ordering::SeqCst);
    }
}
/// Pause after a failed `accept()`, so that the loop cannot spin.
const ACCEPT_ERROR_PAUSE: Duration = Duration::from_millis(50);

/// A refusal: status and body.
type Refusal = (StatusCode, ApiError);
type Answer<T> = std::result::Result<T, Refusal>;

/// One dataset and what runs on it.
struct Slot {
    dataset: Arc<dyn AdminDataset>,
    /// One change or check at a time.
    busy: Arc<Semaphore>,
    /// One reading at a time for each socket. A disk that hangs keeps its thread for ever, also after whoever
    /// asked has gone, and the files are served from the same threads.
    reading: [Arc<Semaphore>; 5],
    /// One question about free space at a time, because a disk that hangs never answers. Everybody
    /// who asks meanwhile gets the same answer.
    asking_space: Arc<Semaphore>,
    asked_space_at: Mutex<tokio::time::Instant>,
    space: watch::Sender<Option<Space>>,
    /// The newest last.
    jobs: Mutex<VecDeque<Job>>,
    /// Who last asked the record of changes for what, and when: the pages of one question are one reading.
    audit_read: Arc<Mutex<Option<(String, Instant)>>>,
}

impl Slot {
    fn new(dataset: Arc<dyn AdminDataset>) -> Self {
        Self {
            dataset,
            busy: Arc::new(Semaphore::new(1)),
            reading: [(); 5].map(|()| Arc::new(Semaphore::new(1))),
            asking_space: Arc::new(Semaphore::new(1)),
            asked_space_at: Mutex::new(tokio::time::Instant::now()),
            space: watch::channel(None).0,
            jobs: Mutex::new(VecDeque::new()),
            audit_read: Arc::default(),
        }
    }

    fn jobs(&self) -> MutexGuard<'_, VecDeque<Job>> {
        self.jobs.lock().unwrap_or_else(PoisonError::into_inner)
    }

    fn job(&self, id: &str) -> Option<Job> {
        self.jobs().iter().find(|job| job.id == id).cloned()
    }

    fn last_job(&self) -> Option<Job> {
        self.jobs().back().cloned()
    }

    fn set_job(&self, job: Job) {
        let mut jobs = self.jobs();
        jobs.retain(|old| old.id != job.id);
        if jobs.len() == KEPT_JOBS {
            jobs.pop_front();
        }
        jobs.push_back(job);
    }
}

struct State {
    slots: Vec<Arc<Slot>>,
    /// The datasets that did not open, as `status` shows them.
    not_open: Vec<DatasetStatus>,
    started: Instant,
    /// Every closure on the blocking pool holds a permit; shutdown waits until it has them all.
    work: Arc<Semaphore>,
    /// Set when the server begins to stop, for work that can end early.
    stopping: AtomicBool,
    /// Makes request ids of two runs of the server differ.
    run: u32,
    requests: AtomicU64,
    refusals: LogLimiter,
    /// When the socket of `[audit]` gave a page.
    audit_pages: Mutex<VecDeque<Instant>>,
    /// Set once somebody looks for alerts.
    alerts: OnceLock<OpenAlerts>,
    /// Set once they can go to NeroNet.
    neronet: OnceLock<NeroNetAlerts>,
    /// What the configuration offers on the network. Set with the view.
    shares: OnceLock<Vec<Share>>,
    /// Set if the configuration has them and their dataset is open.
    spaces: OnceLock<Arc<Spaces>>,
    /// The dataset of `[spaces]`. Set if the configuration has them.
    spaces_dataset: OnceLock<String>,
    /// Set with the socket for old versions.
    my: OnceLock<my::My>,
    /// What clients can mount, and whom NeroNet can name. Set once the shares are there.
    offered: OnceLock<permissions::Offered>,
}

/// Which socket a request came through.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Door {
    /// For root and the server's account: everything.
    Admin,
    /// For whoever the rights of the file let in: the owner's page (ADR-0022). It shows and changes nothing.
    View,
    /// For the program that brings the orders (ADR-0023): it lists, makes and closes spaces and sets their limits.
    Spaces,
    /// For the page on which people get back their own old versions: `/v1/my` and nothing else.
    Versions,
    /// For the page with the record of who changed what (`[audit] socket`): it reads that and who may open
    /// what, and nothing else.
    Audit,
}

/// Who asked, for the log.
#[derive(Clone)]
struct Caller {
    uid: u32,
    pid: Option<i32>,
    request_id: String,
    door: Door,
}

impl Caller {
    fn refuse(
        &self,
        status: StatusCode,
        code: &str,
        message: impl Into<String>,
        next_step: impl Into<String>,
    ) -> Refusal {
        let error = ApiError {
            code: code.to_owned(),
            message: message.into(),
            next_step: next_step.into(),
            request_id: self.request_id.clone(),
        };
        (status, error)
    }

    fn bad_request(&self, message: impl Into<String>) -> Refusal {
        self.refuse(
            StatusCode::BAD_REQUEST,
            "bad_request",
            message,
            "Correct what the message names, then send it again.",
        )
    }

    /// What an error of the engine means for the person who asked.
    fn engine_error(&self, dataset: &str, e: &Error) -> Refusal {
        let (status, code, next_step) = match e.kind() {
            ErrorKind::ReadOnly => (
                StatusCode::CONFLICT,
                "dataset_read_only",
                format!("Run `nerofs status {dataset}`: it says why and what to do."),
            ),
            ErrorKind::NoSpace => (
                StatusCode::INSUFFICIENT_STORAGE,
                "no_space",
                "Make room on the disks of journal_dir, metadata_dir and data_dir, then try again."
                    .to_owned(),
            ),
            ErrorKind::InvalidArgument => (
                StatusCode::CONFLICT,
                "refused",
                "Nothing was changed. Correct what the message names, then try again.".to_owned(),
            ),
            ErrorKind::Unavailable => (
                StatusCode::SERVICE_UNAVAILABLE,
                "stopping",
                "Try again when the server has started.".to_owned(),
            ),
            ErrorKind::Corrupt => (
                StatusCode::INTERNAL_SERVER_ERROR,
                "damaged",
                "Keep the dataset as it is and read docs/OPERATIONS.md, section 5.6.".to_owned(),
            ),
            _ => (
                StatusCode::INTERNAL_SERVER_ERROR,
                "failed",
                format!(
                    "Run `nerofs status {dataset}` and read the server's log: journalctl -u nerofs"
                ),
            ),
        };
        let message = if e.kind() == ErrorKind::InvalidArgument {
            e.message().to_owned()
        } else {
            e.to_string()
        };
        self.refuse(status, code, message, next_step)
    }

    fn space_error(&self, dataset: &str, e: SpaceError) -> Refusal {
        match e {
            SpaceError::Refused {
                status,
                code,
                message,
                next_step,
            } => self.refuse(status, code, message, next_step),
            SpaceError::Engine(e) => self.engine_error(dataset, &e),
        }
    }

    fn no_such_snapshot(&self, dataset: &str) -> Refusal {
        self.refuse(
            StatusCode::NOT_FOUND,
            "no_such_snapshot",
            "the dataset has no such snapshot, or no longer",
            format!("`nerofs snapshot list {dataset}` shows them."),
        )
    }

    /// As [`Self::snapshot_error`], for a new one. Less than a completely full disk is enough to refuse it.
    fn new_snapshot_error(&self, dataset: &str, e: &Error) -> ApiError {
        if e.kind() != ErrorKind::NoSpace {
            return self.snapshot_error(dataset, e);
        }
        let (_, error) = self.refuse(
            StatusCode::INSUFFICIENT_STORAGE,
            "no_space",
            "a disk of this dataset has no room for a new snapshot; nothing was changed",
            format!(
                "df shows which one: that of journal_dir, metadata_dir or data_dir. Enlarge it, remove something there \
                 that does not belong to NeroFS, or delete snapshots that nobody needs: nerofs snapshot list {dataset}"
            ),
        );
        error
    }

    /// What kept a backup image from being made.
    fn image_error(&self, dataset: &str, e: &Error) -> ApiError {
        if e.kind() == ErrorKind::NotFound {
            let (_, error) = self.refuse(
                StatusCode::CONFLICT,
                "data_missing",
                e.message(),
                format!(
                    "Copy the files of dataset {dataset} out of its share: that also reads what is only in the S3 store, \
                     and names every file that cannot be read any more."
                ),
            );
            return error;
        }
        if e.kind() != ErrorKind::NoSpace {
            return self.engine_error(dataset, e).1;
        }
        let (_, error) = self.refuse(
            StatusCode::INSUFFICIENT_STORAGE,
            "no_space",
            e.message(),
            "No image was left behind. Make room on that disk, or enlarge it, then try again.",
        );
        error
    }

    /// The same for what was asked of a snapshot, on a dataset that can have them.
    fn snapshot_error(&self, dataset: &str, e: &Error) -> ApiError {
        let refuse = |code: &str, message: &str, next_step: String| {
            self.refuse(StatusCode::CONFLICT, code, message, next_step)
        };
        let (_, error) = match e.kind() {
            ErrorKind::AlreadyExists => refuse(
                "name_in_use",
                "a snapshot with this name exists already",
                "Choose another name.".to_owned(),
            ),
            ErrorKind::NotFound | ErrorKind::Stale => self.no_such_snapshot(dataset),
            ErrorKind::NotPermitted => refuse(
                "held",
                "the snapshot has a hold and cannot be deleted before that ends",
                format!("`nerofs snapshot list {dataset}` shows until when."),
            ),
            ErrorKind::Unsupported => refuse(
                "erasing",
                "a secure erase is not finished, and until then no snapshot can be taken",
                "Try again later. If it stays so, read the server's log: journalctl -u nerofs"
                    .to_owned(),
            ),
            // The name was checked before.
            ErrorKind::InvalidArgument => refuse(
                "refused",
                e.message(),
                format!("To delete one that nobody needs: nerofs snapshot list {dataset}"),
            ),
            // Found before anything was done.
            ErrorKind::NoSpace => self.refuse(
                StatusCode::INSUFFICIENT_STORAGE,
                "no_space",
                "a disk of this dataset has no room left, not even for that; nothing was changed",
                "df shows which one: that of journal_dir, metadata_dir or data_dir. First remove something there that does \
                 not belong to NeroFS, or enlarge it: 100 MB are enough. If it has room, its files may be too many: df -i shows that. Then try again. Never delete anything inside \
                 these directories by hand.",
            ),
            ErrorKind::ReadOnly | ErrorKind::Unavailable => self.engine_error(dataset, e),
            // The work is noted before it is finished.
            _ => self.refuse(
                StatusCode::INTERNAL_SERVER_ERROR,
                "outcome_unknown",
                format!("this ended with an error, and may have been done all the same: {e}"),
                format!(
                    "Run `nerofs status {dataset}` first: it says whether the dataset still works. Then \
                     `nerofs snapshot list {dataset}` shows what there is."
                ),
            ),
        };
        error
    }

    fn stopping(&self) -> Refusal {
        self.refuse(
            StatusCode::SERVICE_UNAVAILABLE,
            "stopping",
            "the server is stopping, or too much work is waiting",
            "Try again in a moment.",
        )
    }
}

/// A change for the log: what and with which values.
struct Change {
    action: &'static str,
    subject: String,
    values: String,
}

impl Change {
    /// The values for the record of who changed what, and for the log of an encrypted dataset. In such a dataset only the record's own seal may cover
    /// names of files, and these actions have some among their values.
    fn values_without_names(&self) -> &str {
        match self.action {
            "snapshot_recover" | "my_recover" => "",
            _ => &self.values,
        }
    }
}

/// The running admin channel.
pub struct AdminChannel {
    state: Arc<State>,
    stop: watch::Sender<bool>,
    tasks: Vec<JoinHandle<()>>,
}

impl std::fmt::Debug for AdminChannel {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("AdminChannel").finish_non_exhaustive()
    }
}

impl AdminChannel {
    /// Creates the socket and serves `datasets` on it until [`Self::stop`]; `failed` are only shown.
    /// Needs a Tokio runtime.
    ///
    /// # Errors
    ///
    /// `InvalidConfig` if the place of the socket is not safe or another server uses it; `Io`.
    pub fn start(
        path: &Path,
        datasets: Vec<Arc<dyn AdminDataset>>,
        failed: &[FailedDataset],
    ) -> Result<Self> {
        let run = u32::try_from(OsRng.next_u64()? >> 32).unwrap_or_default();
        let (socket, listener) = AdminSocket::bind(path)?;
        let listener = in_runtime(listener)?;
        let slots = datasets
            .into_iter()
            .map(|dataset| Arc::new(Slot::new(dataset)))
            .collect();
        let state = Arc::new(State {
            slots,
            not_open: failed.iter().map(not_open).collect(),
            started: Instant::now(),
            work: Arc::new(Semaphore::new(MAX_WORK as usize)),
            stopping: AtomicBool::new(false),
            run,
            requests: AtomicU64::new(0),
            refusals: LogLimiter::new(),
            audit_pages: Mutex::default(),
            alerts: OnceLock::new(),
            neronet: OnceLock::new(),
            shares: OnceLock::new(),
            spaces: OnceLock::new(),
            spaces_dataset: OnceLock::new(),
            my: OnceLock::new(),
            offered: OnceLock::new(),
        });
        tracing::info!(socket = %socket.path().display(), "admin channel open for root");
        let (stop, stopping) = watch::channel(false);
        let door = Door::Admin;
        let task = tokio::spawn(accept_loop(
            Arc::clone(&state),
            door,
            socket,
            listener,
            stopping,
        ));
        Ok(Self {
            state,
            stop,
            tasks: vec![task],
        })
    }

    /// Opens a second socket at `path` for the owner's page: whoever may open the file can read the state
    /// of the server and `shares`, and can change nothing. It has connections of its own, so a page that
    /// takes them all does not keep root out. Only the first call counts for `shares`.
    ///
    /// # Errors
    ///
    /// As [`Self::start`].
    pub fn open_view(&mut self, path: &Path, shares: Vec<Share>) -> Result<()> {
        let (socket, listener) = AdminSocket::bind_for_group(path)?;
        let listener = in_runtime(listener)?;
        let _ = self.state.shares.set(shares);
        tracing::info!(socket = %socket.path().display(), "view for the owner's page open, read only");
        self.tasks.push(tokio::spawn(accept_loop(
            Arc::clone(&self.state),
            Door::View,
            socket,
            listener,
            self.stop.subscribe(),
        )));
        Ok(())
    }

    /// Takes orders for the spaces in `dataset`; `spaces` is `None` if that did not open. Only the first call counts.
    pub fn publish_spaces(&self, dataset: &str, spaces: Option<Arc<Spaces>>) {
        let _ = self.state.spaces_dataset.set(dataset.to_owned());
        if let Some(spaces) = spaces {
            let _ = self.state.spaces.set(spaces);
        }
    }

    /// Opens a socket at `path` for the program that brings the orders for spaces. Whoever may open the file can
    /// list, make and close them and set their limits, and nothing else. It has connections of its own.
    ///
    /// # Errors
    ///
    /// As [`Self::start`].
    pub fn open_spaces(&mut self, path: &Path) -> Result<()> {
        let (socket, listener) = AdminSocket::bind_for_group(path)?;
        let listener = in_runtime(listener)?;
        tracing::info!(socket = %socket.path().display(), "socket for spaces open");
        self.tasks.push(tokio::spawn(accept_loop(
            Arc::clone(&self.state),
            Door::Spaces,
            socket,
            listener,
            self.stop.subscribe(),
        )));
        Ok(())
    }

    /// Opens a socket at `path` for the page on which people get back their own old versions, for those of `exports`
    /// that `shares` lists. Whoever may open the file sees the names in them, also of what was deleted, and can
    /// have copies made in them, each with the rights of the one person behind the share. It has connections of
    /// its own. Only the first call counts.
    ///
    /// # Errors
    ///
    /// As [`Self::start`].
    pub fn open_versions(
        &mut self,
        path: &Path,
        shares: Vec<String>,
        exports: Weak<SharedExports>,
    ) -> Result<()> {
        let (socket, listener) = AdminSocket::bind_for_group(path)?;
        let listener = in_runtime(listener)?;
        let _ = self.state.my.set(my::My::new(shares, exports));
        tracing::info!(socket = %socket.path().display(), "socket for old versions open");
        self.tasks.push(tokio::spawn(accept_loop(
            Arc::clone(&self.state),
            Door::Versions,
            socket,
            listener,
            self.stop.subscribe(),
        )));
        Ok(())
    }

    /// Opens a socket at `path` for the page that shows the records of who changed what. Whoever may open the file sees
    /// the names of all files in them, and can ask who may open what, and nothing else. It has connections of its own.
    ///
    /// # Errors
    ///
    /// As [`Self::start`].
    pub fn open_audit(&mut self, path: &Path) -> Result<()> {
        let (socket, listener) = AdminSocket::bind_for_group(path)?;
        let listener = in_runtime(listener)?;
        tracing::info!(socket = %socket.path().display(), "socket for the record of changes open, read only");
        self.tasks.push(tokio::spawn(accept_loop(
            Arc::clone(&self.state),
            Door::Audit,
            socket,
            listener,
            self.stop.subscribe(),
        )));
        Ok(())
    }

    /// Lets questions about permissions look at `exports`, as `config` has them. Only the first call counts.
    pub fn publish_exports(&self, config: &Config, exports: Weak<SharedExports>) {
        let offered = permissions::Offered::new(config, exports);
        let _ = self.state.offered.set(offered);
    }

    /// Shows `alerts` in the status. Only the first call counts.
    pub fn publish_alerts(&self, alerts: OpenAlerts) {
        let _ = self.state.alerts.set(alerts);
    }

    /// Lets root turn the alerts to NeroNet on and off. Only the first call counts.
    pub fn publish_neronet(&self, neronet: NeroNetAlerts) {
        let _ = self.state.neronet.set(neronet);
    }

    /// Refuses new work, waits up to `patience` for what runs, then closes the channel. Returns
    /// whether all work ended; if not, a dataset is still in use.
    pub async fn stop(self, patience: Duration) -> bool {
        self.state.stopping.store(true, Ordering::SeqCst);
        let idle = tokio::time::timeout(patience, self.state.work.acquire_many(MAX_WORK)).await;
        let done = matches!(idle, Ok(Ok(_)));
        if !done {
            // Giving up the wait also gave its permits back; nothing may start with them now.
            self.state.work.close();
            tracing::warn!("an admin command is still running; the server stops without it");
        }
        self.stop.send_replace(true);
        for task in self.tasks {
            if let Err(e) = task.await {
                tracing::error!(error = %e, "the admin channel failed");
            }
        }
        done
    }
}

fn in_runtime(listener: std::os::unix::net::UnixListener) -> Result<UnixListener> {
    UnixListener::from_std(listener)
        .map_err(|e| Error::new(ErrorKind::Io, format!("[admin] socket: {e}")).with_source(e))
}

async fn accept_loop(
    state: Arc<State>,
    door: Door,
    socket: AdminSocket,
    listener: UnixListener,
    mut stopping: watch::Receiver<bool>,
) {
    let slots = Arc::new(Semaphore::new(MAX_CONNECTIONS));
    let extra = Arc::new(Semaphore::new(MAX_TURNED_AWAY));
    let mut tasks = JoinSet::new();
    loop {
        tokio::select! {
            biased;
            () = wait_for_shutdown(&mut stopping) => break,
            Some(ended) = tasks.join_next(), if !tasks.is_empty() => {
                if let Err(e) = ended
                    && e.is_panic()
                {
                    tracing::error!("an admin connection handler panicked");
                }
            }
            accepted = listener.accept() => match accepted {
                Ok((stream, _)) => {
                    let (slot, turned_away) = match Arc::clone(&slots).try_acquire_owned() {
                        Ok(slot) => (slot, false),
                        Err(_) => match Arc::clone(&extra).try_acquire_owned() {
                            Ok(slot) => (slot, true),
                            // Too many even for that: the connection closes.
                            Err(_) => continue,
                        },
                    };
                    let state = Arc::clone(&state);
                    tasks.spawn(async move {
                        let _slot = slot;
                        serve(state, door, stream, turned_away).await;
                    });
                }
                Err(e) => {
                    tracing::warn!(error = %e, "accept failed on the admin socket");
                    tokio::time::sleep(ACCEPT_ERROR_PAUSE).await;
                }
            },
        }
    }
    drop(listener);
    drop(socket);
    let _ = tokio::time::timeout(SHUTDOWN_GRACE, async {
        while tasks.join_next().await.is_some() {}
    })
    .await;
}

async fn serve(state: Arc<State>, door: Door, stream: UnixStream, turned_away: bool) {
    let peer = stream.peer_cred();
    let service = service_fn(move |request: Request<Incoming>| {
        let state = Arc::clone(&state);
        let peer = peer.as_ref().ok().map(|c| (c.uid(), c.pid()));
        async move { Ok::<_, Infallible>(state.answer(door, peer, request, turned_away).await) }
    });
    let exchange = hyper::server::conn::http1::Builder::new()
        .timer(TokioTimer::new())
        .header_read_timeout(REQUEST_TIMEOUT)
        .keep_alive(false)
        .max_buf_size(MAX_HEAD_BYTES)
        .serve_connection(TokioIo::new(stream), service);
    match tokio::time::timeout(EXCHANGE_TIMEOUT, exchange).await {
        Ok(Ok(())) => {}
        Ok(Err(e)) => tracing::debug!(error = %e, "admin connection failed"),
        Err(_) => tracing::debug!("admin connection timed out"),
    }
}

fn json<T: Serialize>(status: StatusCode, body: &T) -> Response<Full<Body>> {
    let (status, text) = match serde_json::to_vec(body) {
        Ok(text) => (status, text),
        Err(e) => {
            tracing::error!(error = %e, "cannot encode an admin answer");
            (StatusCode::INTERNAL_SERVER_ERROR, b"{}".to_vec())
        }
    };
    let mut response = Response::new(Full::new(Body::from(text)));
    *response.status_mut() = status;
    let headers = response.headers_mut();
    headers.insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static("application/json"),
    );
    headers.insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    response
}

fn job_answer(job: &Job) -> Response<Full<Body>> {
    let status = if job.state == JobState::Running {
        StatusCode::ACCEPTED
    } else {
        StatusCode::OK
    };
    json(status, job)
}

impl State {
    async fn answer(
        self: Arc<Self>,
        door: Door,
        peer: Option<(u32, Option<i32>)>,
        request: Request<Incoming>,
        turned_away: bool,
    ) -> Response<Full<Body>> {
        let n = self.requests.fetch_add(1, Ordering::Relaxed);
        let request_id = format!("{:08x}-{n}", self.run);
        let (uid, pid) = peer.unwrap_or((u32::MAX, None));
        let caller = Caller {
            uid,
            pid,
            request_id,
            door,
        };
        let allowed = peer.is_some() && (door != Door::Admin || uid == 0 || uid == server_uid());
        let answer = if allowed && turned_away {
            Err(caller.refuse(
                StatusCode::SERVICE_UNAVAILABLE,
                "too_many_requests",
                "too many admin commands are running at once; nothing was done",
                "Try again in a moment.",
            ))
        } else if allowed {
            self.route(door, &caller, request).await
        } else {
            if let Some(suppressed_before) = self.refusals.allow() {
                tracing::warn!(
                    target: AUDIT_TARGET, event = "admin_refused", request_id = %caller.request_id,
                    uid, pid, suppressed_before, "admin channel used by another user"
                );
            }
            Err(caller.refuse(
                StatusCode::FORBIDDEN,
                "forbidden",
                "only root may manage this server",
                "Run the command with sudo.",
            ))
        };
        answer.unwrap_or_else(|(status, error)| json(status, &ErrorReply { error }))
    }

    async fn route(
        self: &Arc<Self>,
        door: Door,
        caller: &Caller,
        request: Request<Incoming>,
    ) -> Answer<Response<Full<Body>>> {
        let (head, body) = request.into_parts();
        // Before anything is looked at: nothing that changes something is a GET.
        if door == Door::View && head.method != Method::GET {
            return Err(caller.refuse(
                StatusCode::FORBIDDEN,
                "read_only",
                "this socket only shows",
                "Changes are made with the command `nerofs`, as root.",
            ));
        }
        let path: Vec<&str> = head.uri.path().split('/').skip(1).collect();
        if door == Door::Spaces && !matches!(path.as_slice(), ["v1", "spaces", ..]) {
            return Err(caller.refuse(
                StatusCode::FORBIDDEN,
                "spaces_only",
                "this socket is for spaces only",
                "Everything else is done with the command `nerofs`, as root.",
            ));
        }
        if door == Door::Versions && !matches!(path.as_slice(), ["v1", "my", ..]) {
            return Err(caller.refuse(
                StatusCode::FORBIDDEN,
                "versions_only",
                "this socket is for old versions only",
                "Everything else is done with the command `nerofs`, as root.",
            ));
        }
        let reads = matches!(
            path.as_slice(),
            ["v1", "audit"]
                | ["v1", "datasets", _, "audit" | "permissions" | "story"]
                | ["v1", "datasets", _, "snapshots", _, "changes"]
        );
        if door == Door::Audit && !(reads && head.method == Method::GET) {
            return Err(caller.refuse(
                StatusCode::FORBIDDEN,
                "audit_only",
                "this socket only shows the record of who changed what, permissions, and the story of a folder",
                "Everything else is done with the command `nerofs`, as root.",
            ));
        }
        let query = head.uri.query();
        let method = &head.method;
        let only = |allowed: Method| {
            if *method == allowed {
                Ok(())
            } else {
                Err(caller.refuse(
                    StatusCode::METHOD_NOT_ALLOWED,
                    "method_not_allowed",
                    format!("this path takes {allowed} requests"),
                    "Correct the request.",
                ))
            }
        };
        let takes_query = matches!(
            path.as_slice(),
            [
                "v1",
                "datasets",
                _,
                "quotas" | "versions" | "audit" | "permissions" | "story"
            ] | ["v1", "datasets", _, "snapshots", _, "folder" | "changes"]
                | ["v1", "my", _, "versions" | "find" | "story"]
                | ["v1", "my", _, "days", _, "folder" | "changes"]
        );
        if query.is_some() && !takes_query {
            return Err(caller.bad_request("this path takes no query parameters"));
        }
        match path.as_slice() {
            ["v1", "status"] => {
                only(Method::GET)?;
                Ok(json(StatusCode::OK, &self.status().await))
            }
            // Not for the page: it has no use for the socket and the ids.
            ["v1", "alerts", "neronet"] if door == Door::Admin => {
                if *method == Method::GET {
                    let state = self.neronet(caller)?.known(SETTING_WAIT).await;
                    return Ok(json(StatusCode::OK, &neronet_answer(state)));
                }
                only(Method::PUT)?;
                let wanted: NeroNetSetting = read_body(caller, body).await?;
                let state = self.set_neronet(caller, wanted).await?;
                Ok(json(StatusCode::OK, &neronet_answer(state)))
            }
            ["v1", "spaces", rest @ ..] if door != Door::View => match rest {
                [] if *method == Method::GET => {
                    let spaces = self.spaces(caller)?;
                    let slot = self.slot(caller, spaces.dataset_name())?;
                    // Outside the closure, because `read` would tell it as a fault.
                    let list = self.read(caller, &slot, move |_| Ok(spaces.list())).await?;
                    let list = list.map_err(|e| caller.space_error(slot.dataset.name(), e))?;
                    Ok(json(StatusCode::OK, &list))
                }
                [] => {
                    only(Method::POST)?;
                    let wanted: SpaceCreate = read_body(caller, body).await?;
                    if wanted.beside_closed && door == Door::Spaces {
                        return Err(caller.refuse(
                            StatusCode::FORBIDDEN,
                            "file_server_only",
                            "the name of a closed space is given away on the file server only",
                            "There, as root: nerofs space create NAME --size SIZE --beside-closed",
                        ));
                    }
                    let change = Change {
                        action: "space_create",
                        subject: wanted.name.clone(),
                        values: format!(
                            "space_limit={} beside_closed={}",
                            wanted.space_limit.0, wanted.beside_closed
                        ),
                    };
                    let done = self.change_space(caller, change, move |spaces| {
                        spaces.create(&wanted.name, wanted.space_limit.0, wanted.beside_closed)
                    });
                    Ok(json(StatusCode::OK, &done.await?))
                }
                [name] => {
                    only(Method::PATCH)?;
                    let wanted: SpaceLimit = read_body(caller, body).await?;
                    let id = which(caller, wanted.id)?;
                    let name = (*name).to_owned();
                    let change = Change {
                        action: "space_limit",
                        subject: name.clone(),
                        values: format!("id={id:?} space_limit={}", wanted.space_limit.0),
                    };
                    let slowly = door == Door::Spaces;
                    let done = self.change_space(caller, change, move |spaces| {
                        spaces.limit(&name, id, wanted.space_limit.0, slowly)
                    });
                    Ok(json(StatusCode::OK, &done.await?))
                }
                [name, verb @ ("close" | "open")] => {
                    only(Method::POST)?;
                    let open = *verb == "open";
                    if open && door == Door::Spaces {
                        return Err(caller.refuse(
                            StatusCode::FORBIDDEN,
                            "file_server_only",
                            "a closed space is opened on the file server only",
                            "There, as root: nerofs space open NAME",
                        ));
                    }
                    let wanted: SpaceWhich = read_body(caller, body).await?;
                    let id = which(caller, wanted.id)?;
                    let slowly = door == Door::Spaces;
                    let name = (*name).to_owned();
                    let change = Change {
                        action: if open { "space_open" } else { "space_close" },
                        subject: name.clone(),
                        values: format!("id={id:?}"),
                    };
                    let done = self.change_space(caller, change, move |spaces| {
                        if open {
                            spaces.open(&name, id)
                        } else {
                            spaces.close(&name, id, slowly)
                        }
                    });
                    let done = done.await?;
                    if let (false, Some(my)) = (open, self.my.get()) {
                        let dataset = self.spaces(caller)?;
                        my.closed(dataset.dataset_name(), &export_name(done.space.id));
                    }
                    Ok(json(StatusCode::OK, &done))
                }
                _ => Err(not_found(caller)),
            },
            ["v1", "audit"] if door == Door::Audit => Ok(json(StatusCode::OK, &self.audited())),
            ["v1", "my", rest @ ..] if door == Door::Versions => match rest {
                [] => {
                    only(Method::GET)?;
                    Ok(json(StatusCode::OK, &self.my_shares(caller).await?))
                }
                [share, "days"] => {
                    only(Method::GET)?;
                    Ok(json(StatusCode::OK, &self.my_days(caller, share).await?))
                }
                [share, "days", id, "folder"] => {
                    only(Method::GET)?;
                    let asked = recover::question(caller, query, true)?;
                    let page = self.my_folder(caller, share, id, asked).await?;
                    Ok(json(StatusCode::OK, &page))
                }
                [share, "versions"] => {
                    only(Method::GET)?;
                    let asked = recover::question(caller, query, false)?;
                    let list = self.my_versions(caller, share, asked).await?;
                    Ok(json(StatusCode::OK, &list))
                }
                [share, "days", id, "recover"] => {
                    only(Method::POST)?;
                    let wanted: MyRecover = read_body(caller, body).await?;
                    let job = self.my_recover(caller, share, id, wanted).await?;
                    Ok(json(StatusCode::ACCEPTED, &job))
                }
                [share, "jobs", id] => {
                    only(Method::GET)?;
                    let job = self.my_job(caller, share, id)?;
                    Ok(json(my_job_status(&job), &job))
                }
                [share, "story"] => {
                    only(Method::GET)?;
                    let asked = story::question(caller, query, false)?;
                    let story = self.my_story(caller, share, asked).await?;
                    Ok(json(StatusCode::OK, &story))
                }
                [share, "days", id, "changes"] => {
                    only(Method::GET)?;
                    let asked = story::question(caller, query, true)?;
                    let page = self.my_changes(caller, share, id, asked).await?;
                    Ok(json(StatusCode::OK, &page))
                }
                [share, "find"] => {
                    only(Method::GET)?;
                    let list = self.my_find(caller, share, query).await?;
                    Ok(json(StatusCode::OK, &list))
                }
                [share, "find", "recover"] => {
                    only(Method::POST)?;
                    let wanted: MyFindRecover = read_body(caller, body).await?;
                    let job = self.my_find_recover(caller, share, &wanted.id).await?;
                    Ok(json(my_job_status(&job), &job))
                }
                _ => Err(my::not_there(caller)),
            },
            ["v1", "overview"] => {
                only(Method::GET)?;
                Ok(json(StatusCode::OK, &self.overview().await))
            }
            ["v1", "datasets", name, rest @ ..] => {
                let slot = self.slot(caller, name)?;
                match rest {
                    ["quotas"] => {
                        only(Method::GET)?;
                        let (after, limit) = page_query(caller, query)?;
                        let page = self.quota_page(caller, &slot, after, limit).await?;
                        Ok(json(StatusCode::OK, &page))
                    }
                    ["quotas", subject] => {
                        let subject = Subject::from_str(subject)
                            .map_err(|e| caller.bad_request(e.to_string()))?;
                        if *method == Method::GET {
                            let quota = self.quota(caller, &slot, subject).await?;
                            return Ok(json(StatusCode::OK, &quota));
                        }
                        only(Method::PATCH)?;
                        let patch: LimitsPatch = read_body(caller, body).await?;
                        let change = self.set_quota(caller, &slot, subject, patch).await?;
                        Ok(json(StatusCode::OK, &change))
                    }
                    ["quota-accounting"] => {
                        only(Method::PUT)?;
                        let wanted: QuotaAccounting = read_body(caller, body).await?;
                        let action = if wanted.enabled {
                            JobAction::QuotaOn
                        } else {
                            JobAction::QuotaOff
                        };
                        self.start_job(caller, &slot, action)
                            .map(|j| job_answer(&j))
                    }
                    ["quota-repair"] => {
                        only(Method::POST)?;
                        no_options(caller, body).await?;
                        self.start_job(caller, &slot, JobAction::QuotaRepair)
                            .map(|j| job_answer(&j))
                    }
                    ["quota-check"] => {
                        only(Method::POST)?;
                        no_options(caller, body).await?;
                        self.start_job(caller, &slot, JobAction::QuotaCheck)
                            .map(|j| job_answer(&j))
                    }
                    ["snapshots"] => {
                        if *method == Method::POST {
                            let wanted: SnapshotCreate = read_body(caller, body).await?;
                            let job = self.create_snapshot(caller, &slot, wanted).await?;
                            return Ok(job_answer(&job));
                        }
                        only(Method::GET)?;
                        let now = self.snapshots(caller, &slot).await?;
                        let list = snapshot_list(slot.dataset.name(), now);
                        Ok(json(StatusCode::OK, &list))
                    }
                    ["snapshots", id] => {
                        only(Method::DELETE)?;
                        let id = snapshot_id(caller, id)?;
                        let wanted: SnapshotDelete = read_body(caller, body).await?;
                        let job = self.delete_snapshot(caller, &slot, id, &wanted).await?;
                        Ok(job_answer(&job))
                    }
                    ["snapshots", id, "keep"] => {
                        only(Method::POST)?;
                        let id = snapshot_id(caller, id)?;
                        let wanted: SnapshotKeep = read_body(caller, body).await?;
                        let job = self.keep_snapshot(caller, &slot, id, wanted).await?;
                        Ok(job_answer(&job))
                    }
                    // For the backup tool, as root: the paths are of no use to the page.
                    ["backup-image"] if door == Door::Admin => {
                        only(Method::POST)?;
                        no_options(caller, body).await?;
                        let job = self.make_backup_image(caller, &slot).await?;
                        Ok(job_answer(&job))
                    }
                    ["backup-image", id] if door == Door::Admin => {
                        only(Method::DELETE)?;
                        no_options(caller, body).await?;
                        let job = self.release_backup_image(caller, &slot, id).await?;
                        Ok(job_answer(&job))
                    }
                    // Names of files are not for the page, which has no login of its own.
                    ["versions"] if door == Door::Admin => {
                        only(Method::GET)?;
                        let asked = recover::question(caller, query, false)?;
                        let list = self.versions(caller, &slot, asked).await?;
                        Ok(json(StatusCode::OK, &list))
                    }
                    ["snapshots", id, "folder"] if door == Door::Admin => {
                        only(Method::GET)?;
                        let id = snapshot_id(caller, id)?;
                        let asked = recover::question(caller, query, true)?;
                        let page = self.folder(caller, &slot, id, asked).await?;
                        Ok(json(StatusCode::OK, &page))
                    }
                    ["snapshots", id, "recover"] => {
                        only(Method::POST)?;
                        let id = snapshot_id(caller, id)?;
                        let wanted: SnapshotRecover = read_body(caller, body).await?;
                        let job = self.recover(caller, &slot, id, wanted).await?;
                        Ok(job_answer(&job))
                    }
                    ["audit"] if matches!(door, Door::Admin | Door::Audit) => {
                        only(Method::GET)?;
                        let asked = audit::question(caller, query)?;
                        let page = self.audit(caller, &slot, asked).await?;
                        Ok(json(StatusCode::OK, &page))
                    }
                    ["permissions"] if matches!(door, Door::Admin | Door::Audit) => {
                        only(Method::GET)?;
                        let asked = permissions::question(caller, query)?;
                        let found = self.permissions(caller, &slot, asked).await?;
                        Ok(json(StatusCode::OK, &found))
                    }
                    ["story"] if matches!(door, Door::Admin | Door::Audit) => {
                        only(Method::GET)?;
                        let asked = story::question(caller, query, false)?;
                        let story = self.story(caller, &slot, asked).await?;
                        Ok(json(StatusCode::OK, &story))
                    }
                    ["snapshots", id, "changes"] if matches!(door, Door::Admin | Door::Audit) => {
                        only(Method::GET)?;
                        let id = snapshot_id(caller, id)?;
                        let asked = story::question(caller, query, true)?;
                        let page = self.changes(caller, &slot, id, asked).await?;
                        Ok(json(StatusCode::OK, &page))
                    }
                    ["audit", "verify"] => {
                        only(Method::POST)?;
                        let wanted: AuditVerify = read_body(caller, body).await?;
                        let job = self.verify_audit(caller, &slot, &wanted)?;
                        Ok(job_answer(&job))
                    }
                    ["changes-ok"] => {
                        only(Method::POST)?;
                        let wanted: ChangesOk = read_body(caller, body).await?;
                        let job = self.changes_ok(caller, &slot, wanted)?;
                        Ok(job_answer(&job))
                    }
                    ["scrub"] => {
                        only(Method::GET)?;
                        let view = self.read(caller, &slot, |d| d.scrub()).await?;
                        Ok(json(StatusCode::OK, &scrub(&view)))
                    }
                    ["scrub", "start"] => {
                        only(Method::POST)?;
                        let bytes = read_bytes(caller, body).await?;
                        let options = if bytes.is_empty() {
                            ScrubStart::default()
                        } else {
                            decode(caller, &bytes)?
                        };
                        let view = self.change_scrub(caller, &slot, Some(options)).await?;
                        Ok(json(StatusCode::OK, &scrub(&view)))
                    }
                    ["scrub", "stop"] => {
                        only(Method::POST)?;
                        no_options(caller, body).await?;
                        let view = self.change_scrub(caller, &slot, None).await?;
                        Ok(json(StatusCode::OK, &scrub(&view)))
                    }
                    ["jobs", id] => {
                        only(Method::GET)?;
                        let job = slot.job(id).ok_or_else(|| {
                            caller.refuse(
                                StatusCode::NOT_FOUND,
                                "not_found",
                                "the server does not remember this job",
                                "It keeps the last jobs of each dataset, until it stops. Its log has \
                                 the result: journalctl -u nerofs --grep audit",
                            )
                        })?;
                        let shown = if door == Door::View {
                            without_names(job)
                        } else {
                            job
                        };
                        Ok(json(StatusCode::OK, &shown))
                    }
                    _ => Err(not_found(caller)),
                }
            }
            _ => Err(not_found(caller)),
        }
    }

    fn neronet(&self, caller: &Caller) -> Answer<&NeroNetAlerts> {
        self.neronet.get().ok_or_else(|| {
            caller.refuse(
                StatusCode::SERVICE_UNAVAILABLE,
                "starting",
                "the server is still starting",
                "Try again in a moment.",
            )
        })
    }

    async fn set_neronet(&self, caller: &Caller, wanted: NeroNetSetting) -> Answer<NeroNetState> {
        let neronet = self.neronet(caller)?.clone();
        if !wanted.enabled && wanted.socket.is_some() {
            return Err(caller.bad_request("socket belongs to enabled = true"));
        }
        let socket = wanted.socket.map(PathBuf::from);
        let change = Change {
            action: "alerts_neronet",
            subject: String::new(),
            values: if wanted.enabled {
                socket
                    .as_ref()
                    .map_or_else(|| "on".to_owned(), |s| format!("on socket={s:?}"))
            } else {
                "off".to_owned()
            },
        };
        let permit = self.work_permit(caller)?;
        let (who, theirs) = (caller.clone(), neronet.clone());
        let done = tokio::task::spawn_blocking(move || {
            let _permit = permit;
            audited(&who, None, &change, || {
                let done = if wanted.enabled {
                    theirs.turn_on(socket.as_deref())
                } else {
                    theirs.turn_off()
                };
                done.map_err(|e| {
                    let kind = match e.kind() {
                        std::io::ErrorKind::InvalidInput => ErrorKind::InvalidArgument,
                        std::io::ErrorKind::Unsupported => ErrorKind::Unsupported,
                        _ => ErrorKind::Io,
                    };
                    Error::new(kind, e.to_string())
                })
            })
        })
        .await;
        flatten(done.ok()).map_err(|e| match e.kind() {
            ErrorKind::InvalidArgument => caller.bad_request(e.message()),
            ErrorKind::Unsupported => caller.refuse(
                StatusCode::CONFLICT,
                "no_state_directory",
                e.message(),
                "Start the server with systemd, as the package does, or set STATE_DIRECTORY to a \
                 directory of its own.",
            ),
            _ => caller.refuse(
                StatusCode::INTERNAL_SERVER_ERROR,
                "failed",
                format!("the setting could not be saved, so nothing changed: {e}"),
                "Look at the disk of /var/lib/nerofs and at the server's log: journalctl -u nerofs",
            ),
        })?;
        Ok(neronet.tried(FIRST_ATTEMPT).await)
    }

    fn spaces(&self, caller: &Caller) -> Answer<Arc<Spaces>> {
        if let Some(spaces) = self.spaces.get() {
            return Ok(Arc::clone(spaces));
        }
        match self.spaces_dataset.get() {
            // Says why it is not open.
            Some(dataset) => {
                self.slot(caller, dataset)?;
                Err(caller.stopping())
            }
            None => Err(caller.refuse(
                StatusCode::NOT_FOUND,
                "no_spaces",
                "this server has no spaces: its configuration has no [spaces]",
                "docs/OPERATIONS.md, section 5.11, says how to set them up.",
            )),
        }
    }

    /// Makes one change to the spaces, between two audit lines also when it is refused.
    async fn change_space(
        &self,
        caller: &Caller,
        change: Change,
        f: impl FnOnce(&Spaces) -> std::result::Result<SpaceChange, SpaceError> + Send + 'static,
    ) -> Answer<SpaceChange> {
        let spaces = self.spaces(caller)?;
        let slot = self.slot(caller, spaces.dataset_name())?;
        // A person who brings back files, for hours perhaps, does not hold up a change to a space, above all no closing.
        // Clients change the dataset meanwhile as well.
        let beside = || self.my.get()?.turn_beside(spaces.dataset_name());
        let busy = match Self::busy_permit(caller, &slot) {
            Ok(free) => Arc::new(free),
            Err(taken) => beside().ok_or(taken)?,
        };
        let permit = self.work_permit(caller)?;
        let (who, theirs) = (caller.clone(), Arc::clone(&slot));
        let done = tokio::task::spawn_blocking(move || {
            let _held = (busy, permit);
            audited(&who, Some(theirs.dataset.as_ref()), &change, || f(&spaces))
        })
        .await;
        done.unwrap_or_else(|_| Err(panicked().into()))
            .map_err(|e| caller.space_error(slot.dataset.name(), e))
    }

    /// The limits in the dataset for spaces are those of the spaces.
    fn not_for_spaces(&self, caller: &Caller, slot: &Slot) -> Answer<()> {
        if self.spaces_dataset.get().map(String::as_str) != Some(slot.dataset.name()) {
            return Ok(());
        }
        Err(caller.refuse(
            StatusCode::CONFLICT,
            "holds_spaces",
            "this dataset holds spaces, and their limits must hold",
            "`nerofs space limit` changes one; `nerofs space list` shows them all.",
        ))
    }

    fn slot(&self, caller: &Caller, name: &str) -> Answer<Arc<Slot>> {
        let found = self.slots.iter().find(|s| s.dataset.name() == name);
        found.map(Arc::clone).ok_or_else(|| {
            if self.not_open.iter().any(|d| d.name == name) {
                return caller.refuse(
                    StatusCode::CONFLICT,
                    "dataset_not_open",
                    format!("dataset {name} did not open when the server started"),
                    format!("Run `nerofs status {name}`: it says why and what to do."),
                );
            }
            let names: Vec<_> = self.slots.iter().map(|s| s.dataset.name()).collect();
            let next = if names.is_empty() {
                "The configuration has no [[dataset]] yet: docs/OPERATIONS.md, section 4."
                    .to_owned()
            } else {
                format!("The datasets are: {}.", names.join(", "))
            };
            // The name comes from the caller, so it is not repeated.
            caller.refuse(
                StatusCode::NOT_FOUND,
                "no_such_dataset",
                "this server has no dataset with that name",
                next,
            )
        })
    }

    fn work_permit(&self, caller: &Caller) -> Answer<OwnedSemaphorePermit> {
        Arc::clone(&self.work)
            .try_acquire_owned()
            .map_err(|_| caller.stopping())
    }

    fn busy_permit(caller: &Caller, slot: &Slot) -> Answer<OwnedSemaphorePermit> {
        Arc::clone(&slot.busy).try_acquire_owned().map_err(|_| {
            caller.refuse(
                StatusCode::CONFLICT,
                "busy",
                "another change or check of this dataset is running",
                format!(
                    "Wait until it is done; `nerofs status {}` shows it.",
                    slot.dataset.name()
                ),
            )
        })
    }

    /// Reads from a dataset on the blocking pool, one at a time for each socket.
    async fn read<T: Send + 'static>(
        &self,
        caller: &Caller,
        slot: &Arc<Slot>,
        f: impl FnOnce(&dyn AdminDataset) -> Result<T> + Send + 'static,
    ) -> Answer<T> {
        let [admin, view, spaces, versions, audit] = &slot.reading;
        let reading = match caller.door {
            Door::Admin => admin,
            Door::View => view,
            Door::Spaces => spaces,
            Door::Versions => versions,
            Door::Audit => audit,
        };
        let turn = tokio::time::timeout(READ_TURN, Arc::clone(reading).acquire_owned()).await;
        let Ok(Ok(turn)) = turn else {
            return Err(caller.refuse(
                StatusCode::SERVICE_UNAVAILABLE,
                "busy",
                "earlier questions about this dataset have no answer yet",
                "Try again in a moment. If it stays so, look at the disk of metadata_dir (dmesg shows errors).",
            ));
        };
        let permit = self.work_permit(caller)?;
        let theirs = Arc::clone(slot);
        let done = tokio::task::spawn_blocking(move || {
            let _held = (permit, turn);
            f(theirs.dataset.as_ref())
        })
        .await;
        flatten(done.ok()).map_err(|e| caller.engine_error(slot.dataset.name(), &e))
    }

    async fn overview(&self) -> Overview {
        let room = |r: &Option<(u64, u64)>| {
            r.map(|(total, free)| Space {
                total_bytes: Bytes(u128::from(total)),
                available_bytes: Bytes(u128::from(free)),
            })
        };
        let status = self.status().await;
        let facts = self.alerts.get().map(OpenAlerts::facts);
        let places = facts.iter().flat_map(|f| f.iter()).map(|f| {
            // In the order in which the alerts watch them.
            let mut rooms = f.rooms.iter().map(room);
            Places {
                dataset: f.dataset.to_string(),
                journal: rooms.next().flatten(),
                metadata: rooms.next().flatten(),
                data: rooms.next().flatten(),
                backup: f.backup.map(|b| BackupState {
                    checked_at: b.checked,
                    max_age_seconds: b.max_age,
                    proven_at: b.proven,
                }),
                snapshots: f.live_snapshots.and_then(|n| u64::try_from(n).ok()),
                collects: f.collects,
                disks: f.disks,
                native: f.native,
            }
        });
        Overview {
            status,
            places: places.collect(),
            shares: self.shares.get().cloned().unwrap_or_default(),
            spaces: self.spaces.get().map(|s| s.names()).unwrap_or_default(),
            backups: self
                .alerts
                .get()
                .and_then(OpenAlerts::backups)
                .map(Arc::unwrap_or_clone),
        }
    }

    async fn status(&self) -> Status {
        // All disks are asked at once, so the longest wait is that of one.
        let asked: Vec<_> = self.slots.iter().map(|s| self.ask_space(s)).collect();
        let mut datasets = Vec::with_capacity(self.slots.len());
        for (slot, asked) in self.slots.iter().zip(asked) {
            let space = match asked {
                Some((mut answer, deadline)) => {
                    match tokio::time::timeout_at(deadline, answer.changed()).await {
                        Ok(Ok(())) => *answer.borrow_and_update(),
                        _ => None,
                    }
                }
                None => None,
            };
            let dataset = &slot.dataset;
            let failures = dataset.failures();
            let state = match &failures {
                None => DatasetState::Closed,
                Some(f) if f.is_empty() => DatasetState::Writable,
                Some(_) => DatasetState::ReadOnly,
            };
            datasets.push(DatasetStatus {
                name: dataset.name().to_owned(),
                id: Some(dataset.id().to_string()),
                state,
                problems: failures
                    .unwrap_or_default()
                    .into_iter()
                    .map(problem)
                    .collect(),
                space,
                quota_accounting: dataset.quota_accounting().unwrap_or(false),
                last_job: slot.last_job().map(without_names),
                alerts: Vec::new(),
                key_copy: None,
                changes_watched: Some(dataset.watches_changes()),
            });
        }
        datasets.extend(self.not_open.iter().cloned());
        let open = self.alerts.get();
        let facts = open.map(OpenAlerts::facts);
        let fact = |name: &str| {
            let mut facts = facts.iter().flat_map(|f| f.iter());
            facts.find(|f| *f.dataset == *name)
        };
        let wall = unix_time(SystemTime::now());
        for d in &mut datasets {
            let sample = fact(&d.name).and_then(|f| f.key_copy.as_ref());
            d.key_copy = sample.map(|k| k.told(wall));
        }
        for alert in open.map(OpenAlerts::get).iter().flat_map(|a| a.iter()) {
            if let Some(d) = datasets.iter_mut().find(|d| *d.name == *alert.dataset) {
                let fact = fact(&alert.dataset);
                d.alerts.push(told(alert.code, alert.since, &d.name, fact));
            }
        }
        // Asked directly as well: a missed one costs data, and the alert comes only with the next look.
        for slot in &self.slots {
            let code = AlertCode::NewFilesRefused;
            if slot.dataset.refuses_new_files()
                && let Some(d) = datasets.iter_mut().find(|d| d.name == slot.dataset.name())
                && !d.alerts.iter().any(|a| a.code == code.as_str())
            {
                let now = SystemTime::now().duration_since(UNIX_EPOCH);
                let now = now.map_or(0, |d| i64::try_from(d.as_secs()).unwrap_or(i64::MAX));
                d.alerts.push(told(code, now, &d.name, None));
            }
        }
        keep_from_restart(&mut datasets);
        Status {
            alerts_checked_at: Some(open.map_or(0, OpenAlerts::last_look)),
            version: env!("CARGO_PKG_VERSION").to_owned(),
            uptime_seconds: self.started.elapsed().as_secs(),
            datasets,
        }
    }

    /// Asks for the free space, or joins whoever is asking. Returns where the answer will be, and
    /// until when to wait for it.
    fn ask_space(
        &self,
        slot: &Arc<Slot>,
    ) -> Option<(watch::Receiver<Option<Space>>, tokio::time::Instant)> {
        // Before the attempt to ask: if somebody else is asking, their answer comes after this.
        let answer = slot.space.subscribe();
        let mut asked_at = slot
            .asked_space_at
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        let Ok(alone) = Arc::clone(&slot.asking_space).try_acquire_owned() else {
            return Some((answer, *asked_at + SPACE_TIMEOUT));
        };
        let permit = Arc::clone(&self.work).try_acquire_owned().ok()?;
        let now = tokio::time::Instant::now();
        *asked_at = now;
        drop(asked_at);
        let slot = Arc::clone(slot);
        tokio::task::spawn_blocking(move || {
            let _permit = permit;
            let space = match slot.dataset.space() {
                Ok(s) => Some(Space {
                    total_bytes: Bytes(u128::from(s.total_bytes)),
                    available_bytes: Bytes(u128::from(s.avail_bytes)),
                }),
                Err(e) => {
                    tracing::warn!(dataset = slot.dataset.name(), error = %e, "cannot read free space");
                    None
                }
            };
            // In this order: whoever finds somebody asking is sure to see the answer.
            drop(alone);
            slot.space.send_replace(space);
        });
        Some((answer, now + SPACE_TIMEOUT))
    }

    async fn quota_page(
        &self,
        caller: &Caller,
        slot: &Arc<Slot>,
        after: Option<Subject>,
        limit: usize,
    ) -> Answer<QuotaPage> {
        require_accounting(caller, slot)?;
        self.read(caller, slot, move |dataset| {
            // One more than asked tells whether there is a next page.
            let mut found = dataset.list_quotas(after.map(to_engine), limit + 1)?;
            let more = found.len() > limit;
            found.truncate(limit);
            let quotas: Vec<_> = found.into_iter().map(from_status).collect();
            let next = quotas.last().filter(|_| more).map(|q: &Quota| q.subject);
            Ok(QuotaPage { quotas, next })
        })
        .await
    }

    async fn quota(&self, caller: &Caller, slot: &Arc<Slot>, subject: Subject) -> Answer<Quota> {
        require_accounting(caller, slot)?;
        self.read(caller, slot, move |dataset| {
            dataset.quota(to_engine(subject)).map(from_status)
        })
        .await
    }

    async fn set_quota(
        &self,
        caller: &Caller,
        slot: &Arc<Slot>,
        subject: Subject,
        patch: LimitsPatch,
    ) -> Answer<QuotaChange> {
        if matches!(subject, Subject::User(0) | Subject::Group(0)) {
            return Err(caller.refuse(
                StatusCode::UNPROCESSABLE_ENTITY,
                "root_has_no_limit",
                "user 0 and group 0 (root) cannot have limits",
                "Limit another user or group, or the whole dataset.",
            ));
        }
        if patch == LimitsPatch::default() {
            return Err(caller.bad_request("the request names no limit to change"));
        }
        if subject != Subject::Dataset {
            self.not_for_spaces(caller, slot)?;
        }
        let busy = Self::busy_permit(caller, slot)?;
        require_accounting(caller, slot)?;
        let permit = self.work_permit(caller)?;
        let (who, theirs) = (caller.clone(), Arc::clone(slot));
        let done = tokio::task::spawn_blocking(move || {
            let _held = (busy, permit);
            let dataset = theirs.dataset.as_ref();
            let mut change = Change {
                action: "quota_set",
                subject: subject.to_string(),
                values: String::new(),
            };
            let engine = to_engine(subject);
            let before = dataset.quota(engine)?;
            let mut limits = before.limits;
            if let Some(space) = patch.space_limit {
                limits.bytes = space.map(|b| b.0);
            }
            if let Some(files) = patch.files_limit {
                limits.inodes = files;
            }
            change.values = format!("{} -> {}", shown(before.limits), shown(limits));
            audited(&who, Some(dataset), &change, || {
                dataset.set_quota(engine, limits)?;
                let after = dataset.quota(engine)?;
                Ok(QuotaChange {
                    before: from_status(before),
                    after: from_status(after),
                })
            })
        })
        .await;
        flatten(done.ok()).map_err(|e| caller.engine_error(slot.dataset.name(), &e))
    }

    /// Starts the check of the stored data, or stops it without `start`. It is no job: other changes go on
    /// for the days it can take.
    async fn change_scrub(
        &self,
        caller: &Caller,
        slot: &Arc<Slot>,
        start: Option<ScrubStart>,
    ) -> Answer<ScrubView> {
        if start.is_some_and(|s| s.s3_full) {
            let known = self.read(caller, slot, |d| d.scrub()).await?;
            if known.remote_bytes.is_none() {
                return Err(caller.refuse(
                    StatusCode::CONFLICT,
                    "no_s3",
                    "this dataset has no copy in an S3 store",
                    "Start the check without --s3-full.",
                ));
            }
        }
        let permit = self.work_permit(caller)?;
        let (who, theirs) = (caller.clone(), Arc::clone(slot));
        let done = tokio::task::spawn_blocking(move || {
            let _held = permit;
            let dataset = theirs.dataset.as_ref();
            let change = Change {
                action: if start.is_some() {
                    "scrub_start"
                } else {
                    "scrub_stop"
                },
                subject: String::new(),
                values: start.map_or_else(String::new, |s| format!("s3_full {}", s.s3_full)),
            };
            audited(&who, Some(dataset), &change, || {
                match start {
                    Some(options) => dataset.start_scrub(options.s3_full)?,
                    None => dataset.pause_scrub()?,
                }
                dataset.scrub()
            })
        })
        .await;
        flatten(done.ok()).map_err(|e| caller.engine_error(slot.dataset.name(), &e))
    }

    /// Starts `action`, or answers at once if there is nothing to do.
    fn start_job(&self, caller: &Caller, slot: &Arc<Slot>, action: JobAction) -> Answer<Job> {
        if action == JobAction::QuotaOff {
            self.not_for_spaces(caller, slot)?;
            if slot.dataset.has_default_limits() {
                return Err(caller.refuse(
                    StatusCode::CONFLICT,
                    "has_default_limits",
                    "this dataset has limits for everybody, which hold only while it is counted what people use",
                    "Remove the table [dataset.default_limits] from the server's configuration first, then: sudo systemctl \
                     restart nerofs",
                ));
            }
        }
        let busy = Self::busy_permit(caller, slot)?;
        let on = slot
            .dataset
            .quota_accounting()
            .map_err(|e| caller.engine_error(slot.dataset.name(), &e))?;
        let mut job = new_job(caller, action);
        match action {
            JobAction::QuotaOn if on => {}
            JobAction::QuotaOff if !on => {}
            JobAction::QuotaRepair | JobAction::QuotaCheck if !on => {
                return Err(accounting_off(caller, slot));
            }
            _ => {
                let change = Change {
                    action: action.as_str(),
                    subject: String::new(),
                    values: String::new(),
                };
                let run = move |dataset: &dyn AdminDataset| run_quota_job(dataset, action);
                return self.work(caller, slot, busy, job, change, run, move |who, name, e| {
                    let (_, mut error) = who.engine_error(name, e);
                    if action == JobAction::QuotaOff && e.kind() == ErrorKind::InvalidArgument {
                        error.next_step = format!(
                            "See the limits with `nerofs quota list {name}`, and remove each \
                             with `nerofs quota set {name} ... --space none --files none`."
                        );
                    }
                    error
                });
            }
        }
        job.state = JobState::Done;
        job.result = Some(JobResult::default());
        Ok(job)
    }

    /// Runs `f` as `job` between two audit lines. `explain` says what an error means, also a panic.
    #[allow(
        clippy::too_many_arguments,
        reason = "each is used once, by three callers"
    )]
    fn work(
        &self,
        caller: &Caller,
        slot: &Arc<Slot>,
        busy: OwnedSemaphorePermit,
        job: Job,
        change: Change,
        f: impl FnOnce(&dyn AdminDataset) -> Result<JobResult> + Send + 'static,
        explain: impl FnOnce(&Caller, &str, &Error) -> ApiError + Send + 'static,
    ) -> Answer<Job> {
        let permit = self.work_permit(caller)?;
        slot.set_job(job.clone());
        let (who, theirs) = (caller.clone(), Arc::clone(slot));
        let mut ended = job.clone();
        tokio::task::spawn_blocking(move || {
            let dataset = theirs.dataset.as_ref();
            match audited(&who, Some(dataset), &change, || f(dataset)) {
                Ok(result) => {
                    ended.state = JobState::Done;
                    ended.result = Some(result);
                }
                Err(e) => {
                    ended.state = JobState::Failed;
                    ended.error = Some(explain(&who, dataset.name(), &e));
                }
            }
            theirs.set_job(ended);
            // Last: whoever finds the dataset free also finds the result.
            drop((busy, permit));
        });
        Ok(job)
    }

    async fn snapshots(&self, caller: &Caller, slot: &Arc<Slot>) -> Answer<SnapshotsNow> {
        // Outside the closure, because `read` would tell it as a fault.
        let now = self
            .read(caller, slot, |dataset| match dataset.snapshots() {
                Err(e) if e.kind() == ErrorKind::Unsupported => Ok(None),
                now => now.map(Some),
            })
            .await?;
        now.ok_or_else(|| {
            caller.refuse(
                StatusCode::CONFLICT,
                "needs_object_mode",
                format!(
                    "dataset {} stores plain files, and those have no snapshots",
                    slot.dataset.name()
                ),
                "Snapshots need a dataset that was created with mode = \"object\": docs/USER_GUIDE.md, section \
                 13. To be able to go back with this one, make backups: docs/OPERATIONS.md, section 6.",
            )
        })
    }

    async fn make_backup_image(self: &Arc<Self>, caller: &Caller, slot: &Arc<Slot>) -> Answer<Job> {
        let busy = Self::busy_permit(caller, slot)?;
        if !self.read(caller, slot, |d| d.keeps_snapshots()).await? {
            return Err(caller.refuse(
                StatusCode::CONFLICT,
                "needs_object_mode",
                format!(
                    "dataset {} stores plain files, and those cannot be saved while it runs",
                    slot.dataset.name()
                ),
                "Save it with a stop: nerofs-backup create (docs/OPERATIONS.md, section 6).",
            ));
        }
        let change = Change {
            action: JobAction::BackupImage.as_str(),
            subject: String::new(),
            values: String::new(),
        };
        let job = new_job(caller, JobAction::BackupImage);
        let state = Arc::clone(self);
        let run = move |dataset: &dyn AdminDataset| {
            let stop = || state.stopping.load(Ordering::SeqCst);
            let image = dataset.make_backup_image(&stop)?;
            Ok(JobResult {
                changed: true,
                image: Some(image),
                ..JobResult::default()
            })
        };
        self.work(caller, slot, busy, job, change, run, Caller::image_error)
    }

    /// At once, and also while other work runs: a backup gives its room back as soon as it has read it.
    async fn release_backup_image(
        &self,
        caller: &Caller,
        slot: &Arc<Slot>,
        id: &str,
    ) -> Answer<Job> {
        let permit = self.work_permit(caller)?;
        let (who, theirs, id) = (caller.clone(), Arc::clone(slot), id.to_owned());
        let done = tokio::task::spawn_blocking(move || {
            let _held = permit;
            let dataset = theirs.dataset.as_ref();
            let change = Change {
                action: "backup_image_release",
                subject: id.clone(),
                values: String::new(),
            };
            audited(&who, Some(dataset), &change, || {
                dataset.release_backup_image(&id)
            })
        })
        .await;
        let changed = flatten(done.ok()).map_err(|e| {
            if e.kind() == ErrorKind::NotFound {
                return caller.refuse(
                    StatusCode::NOT_FOUND,
                    "not_found",
                    e.message(),
                    "Nothing was removed. It goes when its backup releases it, or after 24 hours.",
                );
            }
            caller.engine_error(slot.dataset.name(), &e)
        })?;
        let mut job = new_job(caller, JobAction::BackupImage);
        job.state = JobState::Done;
        job.result = Some(JobResult {
            changed,
            ..JobResult::default()
        });
        Ok(job)
    }

    async fn create_snapshot(
        &self,
        caller: &Caller,
        slot: &Arc<Slot>,
        wanted: SnapshotCreate,
    ) -> Answer<Job> {
        if let Err(why) = check_new_name(&wanted.name) {
            return Err(caller.refuse(
                StatusCode::UNPROCESSABLE_ENTITY,
                "bad_name",
                why,
                "Choose another name, for example before-update.",
            ));
        }
        let busy = Self::busy_permit(caller, slot)?;
        // Refuses a dataset that cannot have any.
        self.snapshots(caller, slot).await?;
        let change = Change {
            action: JobAction::SnapshotCreate.as_str(),
            subject: wanted.name.clone(),
            values: String::new(),
        };
        let job = new_job(caller, JobAction::SnapshotCreate);
        let run = move |dataset: &dyn AdminDataset| {
            let new = dataset.create_snapshot(&wanted.name)?;
            Ok(snapshot_result(&new))
        };
        self.work(
            caller,
            slot,
            busy,
            job,
            change,
            run,
            Caller::new_snapshot_error,
        )
    }

    async fn keep_snapshot(
        &self,
        caller: &Caller,
        slot: &Arc<Slot>,
        id: u64,
        SnapshotKeep { keep }: SnapshotKeep,
    ) -> Answer<Job> {
        let busy = Self::busy_permit(caller, slot)?;
        let now = self.snapshots(caller, slot).await?;
        let Some(found) = now.records.into_iter().find(|s| s.snapshot_id == id) else {
            return Err(caller.no_such_snapshot(slot.dataset.name()));
        };
        let change = Change {
            action: JobAction::SnapshotKeep.as_str(),
            subject: found.name,
            values: format!("id={id} keep={keep}"),
        };
        let job = new_job(caller, JobAction::SnapshotKeep);
        let run = move |dataset: &dyn AdminDataset| {
            let (now, changed) = dataset.keep_snapshot(id, keep)?;
            Ok(JobResult {
                changed,
                ..snapshot_result(&now)
            })
        };
        self.work(caller, slot, busy, job, change, run, Caller::snapshot_error)
    }

    /// Ends the alert about many changed files.
    fn changes_ok(
        &self,
        caller: &Caller,
        slot: &Arc<Slot>,
        ChangesOk { keep }: ChangesOk,
    ) -> Answer<Job> {
        let busy = Self::busy_permit(caller, slot)?;
        let change = Change {
            action: JobAction::ChangesOk.as_str(),
            subject: String::new(),
            values: format!("keep={keep}"),
        };
        let run = move |dataset: &dyn AdminDataset| {
            let ended = dataset.changes_ok(keep)?.ok_or_else(|| {
                Error::new(
                    ErrorKind::Unsupported,
                    "the dataset has no table [dataset.many_changes]",
                )
            })?;
            Ok(JobResult {
                changed: ended.changed,
                snapshots: ended.snapshots.iter().map(to_api).collect(),
                ..JobResult::default()
            })
        };
        let job = new_job(caller, JobAction::ChangesOk);
        self.work(
            caller,
            slot,
            busy,
            job,
            change,
            run,
            |who, name, e| match e.kind() {
                ErrorKind::Unsupported => {
                    who.refuse(
                        StatusCode::CONFLICT,
                        "not_watched",
                        format!("nothing counts changed files on dataset {name}, so there is no such alert"),
                        "To switch it on, add [dataset.many_changes] to the dataset in the server's configuration and restart \
                         the server.",
                    )
                    .1
                }
                ErrorKind::Io => {
                    who.refuse(
                        StatusCode::INTERNAL_SERVER_ERROR,
                        "still_open",
                        format!("the alert is still open: {e}"),
                        "Look at the disk of the server's own directory (/var/lib/nerofs), then try again.",
                    )
                    .1
                }
                _ => who.engine_error(name, e).1,
            },
        )
    }

    async fn delete_snapshot(
        &self,
        caller: &Caller,
        slot: &Arc<Slot>,
        id: u64,
        wanted: &SnapshotDelete,
    ) -> Answer<Job> {
        let busy = Self::busy_permit(caller, slot)?;
        // An id is never given twice and a snapshot keeps its name, so nothing can change until it is deleted.
        let now = self.snapshots(caller, slot).await?;
        let dataset = slot.dataset.name();
        let Some(found) = now.records.into_iter().find(|s| s.snapshot_id == id) else {
            return Err(caller.no_such_snapshot(dataset));
        };
        if wanted.confirm != format!("{dataset}@{}", found.name) {
            return Err(caller.refuse(
                StatusCode::CONFLICT,
                "not_confirmed",
                "the snapshot with this id has another name; nothing was deleted",
                format!("Look again: nerofs snapshot list {dataset}"),
            ));
        }
        let change = Change {
            action: JobAction::SnapshotDelete.as_str(),
            subject: found.name.clone(),
            values: format!("id={id}"),
        };
        let job = new_job(caller, JobAction::SnapshotDelete);
        let run = move |dataset: &dyn AdminDataset| {
            dataset.delete_snapshot(id)?;
            Ok(snapshot_result(&found))
        };
        self.work(caller, slot, busy, job, change, run, Caller::snapshot_error)
    }
}

/// The socket for spaces must say which one it means: an order may arrive after the name changed hands.
fn which(caller: &Caller, id: Option<u32>) -> Answer<Option<u32>> {
    if id.is_none() && caller.door == Door::Spaces {
        return Err(caller.bad_request("id is missing: the number of the space"));
    }
    Ok(id)
}

/// Names of files are only for whoever asked for that work, and not for the owner's page.
fn without_names(mut job: Job) -> Job {
    if let Some(result) = &mut job.result {
        result.recovered = None;
        result.image = None;
    }
    job
}

fn snapshot_id(caller: &Caller, text: &str) -> Answer<u64> {
    let id = text.parse::<u64>().ok();
    // One spelling: no sign, no leading zeros.
    id.filter(|n| n.to_string() == text)
        .ok_or_else(|| caller.bad_request("the id of a snapshot is a number"))
}

fn new_job(caller: &Caller, action: JobAction) -> Job {
    Job {
        id: caller.request_id.clone(),
        action,
        state: JobState::Running,
        result: None,
        error: None,
    }
}

/// The rules for a name that somebody gives. The engine allows nearly everything; this can be typed again on any
/// keyboard, and in a command.
fn check_new_name(name: &str) -> std::result::Result<(), &'static str> {
    let good = |b: u8| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.');
    if !(1..=64).contains(&name.len()) || !name.bytes().all(good) {
        return Err(
            "the name of a snapshot has 1 to 64 letters without accents, digits, -, _ and .",
        );
    }
    if !name.starts_with(|c: char| c.is_ascii_alphanumeric()) {
        return Err("the name of a snapshot begins with a letter or a digit");
    }
    // One of these would keep the schedule from taking its own at that minute.
    if name.to_ascii_lowercase().starts_with("auto-") {
        return Err("names that begin with auto- belong to the snapshots by schedule");
    }
    Ok(())
}

fn snapshot_list(dataset: &str, now: SnapshotsNow) -> SnapshotList {
    let gone: &[u64] = now
        .schedule
        .as_ref()
        .filter(|s| s.sample.expires && s.sample.dated.is_none())
        .map_or(&[], |s| &s.not_needed);
    let snapshots = now.records.iter().map(|s| nerofs_api::Snapshot {
        goes: gone.contains(&s.snapshot_id),
        ..to_api(s)
    });
    SnapshotList {
        snapshots: snapshots.collect(),
        collects: now.collects,
        most: u64::try_from(MAX_LIVE_SNAPSHOTS).unwrap_or(u64::MAX),
        schedule: now.schedule.as_ref().map(|s| SnapshotPlan {
            hourly: s.keeps.hourly.into(),
            daily: s.keeps.daily.into(),
            weekly: s.keeps.weekly.into(),
            monthly: s.keeps.monthly.into(),
            expires: s.sample.expires,
            next_not_before: s.next.map(|t| t.secs()),
            last_success: s.sample.last_success,
            problem: in_the_way(&s.sample, dataset, s.sample.silent >= SNAPSHOTS_SILENT).map(
                |(message, next_step)| Problem {
                    code: AlertCode::SnapshotsStopped.as_str().to_owned(),
                    message: message.to_owned(),
                    next_step,
                },
            ),
        }),
    }
}

fn to_api(s: &SnapshotRecord) -> nerofs_api::Snapshot {
    use nerofs_api::SnapshotOrigin as Told;
    nerofs_api::Snapshot {
        id: s.snapshot_id.to_string(),
        name: s.name.clone(),
        taken_at: s.created.secs(),
        taken_by: match s.origin {
            SnapshotOrigin::Manual => Told::Manual,
            SnapshotOrigin::Schedule => Told::Schedule,
            SnapshotOrigin::Alarm => Told::Alarm,
            SnapshotOrigin::Backup => Told::Backup,
            SnapshotOrigin::BeforeRestore => Told::BeforeRestore,
        },
        held_until: s.hold_until.map(|t| t.secs()),
        goes: false,
        kept: s.is_kept(),
    }
}

fn snapshot_result(s: &SnapshotRecord) -> JobResult {
    JobResult {
        changed: true,
        snapshot: Some(to_api(s)),
        ..JobResult::default()
    }
}

fn scrub(view: &ScrubView) -> Scrub {
    let secs = |t: Option<nerofs_core::time::Timestamp>| t.map(|t| t.secs());
    let now = SystemTime::now().duration_since(UNIX_EPOCH);
    let now = now.map_or(0, |d| i64::try_from(d.as_secs()).unwrap_or(i64::MAX));
    let (activity, resumes_in_seconds) = match view.activity {
        ScrubActivity::Running => (Activity::Running, None),
        ScrubActivity::Idle => (Activity::Idle, None),
        ScrubActivity::Paused(left) => (Activity::Stopped, Some(left.as_secs())),
        ScrubActivity::Off => (Activity::Off, None),
        ScrubActivity::Ended => (Activity::ReadOnly, None),
    };
    let checks = view.targets.iter().map(|t| ScrubCheck {
        part: check_name(t.target).to_owned(),
        running: t.in_progress,
        started_at: secs(t.started),
        completed_at: secs(t.completed),
        result: t.outcome.map(|o| match o {
            ScrubOutcome::Clean => ScrubResult::Intact,
            ScrubOutcome::Damaged if t.open_findings == 0 => ScrubResult::Repaired,
            ScrubOutcome::Damaged => ScrubResult::Damaged,
            ScrubOutcome::Inconclusive => ScrubResult::Unclear,
            ScrubOutcome::Unverifiable => ScrubResult::NotCheckable,
        }),
    });
    Scrub {
        activity,
        resumes_in_seconds,
        enabled: view.config.enabled,
        interval_days: view.config.interval_days,
        max_mib_per_second: view.config.max_mib_per_second,
        contents_checked: view.contents,
        s3_bytes: view.remote_bytes.map(|n| Bytes(u128::from(n))),
        checks: checks.collect(),
        damaged: view.health.open_damage,
        damage_incomplete: view.health.findings_lost,
        unclear: view.health.unclear,
        disk_silent: view.health.disk_silent,
        late: secs(view.health.late_at).is_some_and(|at| at <= now),
        last_repaired_at: secs(view.health.last_repaired),
    }
}

fn run_quota_job(dataset: &dyn AdminDataset, action: JobAction) -> Result<JobResult> {
    match action {
        JobAction::QuotaOn | JobAction::QuotaRepair | JobAction::QuotaOff => {
            dataset.set_quota_accounting(action != JobAction::QuotaOff)?;
            Ok(JobResult {
                changed: true,
                ..JobResult::default()
            })
        }
        JobAction::SnapshotCreate
        | JobAction::SnapshotDelete
        | JobAction::SnapshotKeep
        | JobAction::SnapshotRecover
        | JobAction::ChangesOk
        | JobAction::AuditVerify
        | JobAction::BackupImage
        | JobAction::Unknown => Err(panicked()),
        JobAction::QuotaCheck => {
            let found = dataset.verify_quotas()?;
            Ok(JobResult {
                changed: false,
                differences_total: u64::try_from(found.len()).unwrap_or(u64::MAX),
                differences: found
                    .into_iter()
                    .take(MAX_PAGE)
                    .map(|m| Difference {
                        subject: from_engine(m.subject),
                        stored: m.stored.map(usage),
                        counted: m.counted.map(usage),
                    })
                    .collect(),
                ..JobResult::default()
            })
        }
    }
}

/// Where `nerofs-spaces alerts on` has the alerts sent, on a machine without a NeroNet node
/// (`packaging/systemd/nerofs-spaces-alerts.socket`).
const SPACES_PROGRAM_SOCKET: &str = "/run/nerofs-alerts/neronet.sock";

fn neronet_answer(state: NeroNetState) -> nerofs_api::NeroNetAlerts {
    let by_program = state.socket.as_deref() == Some(Path::new(SPACES_PROGRAM_SOCKET));
    let socket = state.socket.as_deref().unwrap_or(Path::new("?")).display();
    let problem = state.problem.map(|p| {
        let (code, mut next_step) = match &p {
            NotTaken::NoNode => (
                "no_node",
                format!(
                    "Is NeroNet running on this machine, and are alerts from NeroFS allowed there? Its node needs \
                     -storage-socket {socket}. If it uses another path, give that one with --node-socket; the \
                     server cannot see sockets below /tmp and /home. It keeps trying."
                ),
            ),
            NotTaken::Forbidden => (
                "forbidden",
                format!(
                    "NeroNet must let NeroFS in: its node needs -whois-group nerofs, and that group must be \
                     able to enter the directory of {socket}. The server keeps trying."
                ),
            ),
            NotTaken::Slow => (
                "slow",
                "Is the NeroNet node all right? Restarting it may help. The server keeps trying.".to_owned(),
            ),
            NotTaken::Refused(_) | NotTaken::Failed(_) => (
                if matches!(p, NotTaken::Refused(_)) {
                    "refused"
                } else {
                    "failed"
                },
                "Are both programs up to date? The log of the NeroNet node may say more. The server keeps \
                 trying."
                    .to_owned(),
            ),
            NotTaken::NobodyLooks => (
                "nobody_looks",
                "Run sudo nerofs status and do what it says there.".to_owned(),
            ),
            NotTaken::Unread(_) => (
                "unread",
                "The server reads it again every minute. If it stays so, choose again: sudo nerofs alerts neronet on, or off."
                    .to_owned(),
            ),
        };
        // There is no node then, and nothing to do about one.
        if by_program && !matches!(p, NotTaken::NobodyLooks | NotTaken::Unread(_)) {
            next_step = "nerofs-spaces brings the alerts to NeroNet from here. To see what it says: sudo systemctl status \
                         nerofs-spaces-alerts.socket nerofs-spaces. The server keeps trying."
                .to_owned();
        }
        Problem {
            code: code.to_owned(),
            message: p.to_string(),
            next_step,
        }
    });
    nerofs_api::NeroNetAlerts {
        enabled: state.on,
        leaving: state.leaving.map(|s| s.display().to_string()),
        socket: state.socket.map(|s| s.display().to_string()),
        server: state.server,
        datasets: state
            .subjects
            .into_iter()
            .map(|(name, id)| NeroNetSubject { name, id })
            .collect(),
        taken_at: state.taken_at,
        problem,
    }
}

/// Runs `f` between two audit lines. A panic becomes an error, so that the second line and the end
/// of the job are never missing while the server lives.
fn audited<T, E: From<Error> + std::fmt::Display>(
    who: &Caller,
    of: Option<&dyn AdminDataset>,
    change: &Change,
    f: impl FnOnce() -> std::result::Result<T, E>,
) -> std::result::Result<T, E> {
    let Change {
        action,
        subject,
        values,
    } = change;
    let dataset = of.map_or("", AdminDataset::name);
    // The log outlives a secure erase.
    let values = if of.is_some_and(AdminDataset::encrypted) {
        change.values_without_names()
    } else {
        values
    };
    let note = |kind, end: &str| {
        if let Some(record) = of.and_then(AdminDataset::recorder) {
            let values = change.values_without_names();
            let text = [*action, subject.as_str(), values, end];
            let text = text.into_iter().filter(|t| !t.is_empty());
            record.note(
                kind,
                Some(who.uid),
                None,
                text.collect::<Vec<_>>().join(" "),
            );
        }
    };
    note(EventKind::AdminStarted, "");
    tracing::info!(
        target: AUDIT_TARGET, event = "admin_started", request_id = %who.request_id, uid = who.uid,
        pid = who.pid, action, dataset, subject, values, "admin command started"
    );
    let result =
        std::panic::catch_unwind(AssertUnwindSafe(f)).unwrap_or_else(|_| Err(panicked().into()));
    note(
        EventKind::AdminEnded,
        if result.is_ok() { "done" } else { "failed" },
    );
    match &result {
        Ok(_) => tracing::info!(
            target: AUDIT_TARGET, event = "admin_done", request_id = %who.request_id, uid = who.uid,
            pid = who.pid, action, dataset, subject, values, "admin command done"
        ),
        Err(e) => tracing::warn!(
            target: AUDIT_TARGET, event = "admin_failed", request_id = %who.request_id, uid = who.uid,
            pid = who.pid, action, dataset, subject, values, error = %e, "admin command failed"
        ),
    }
    result
}

fn my_job_status(job: &MyJob) -> StatusCode {
    if job.state == JobState::Running {
        StatusCode::ACCEPTED
    } else {
        StatusCode::OK
    }
}

fn panicked() -> Error {
    Error::new(ErrorKind::Io, "internal error, see the server's log")
}

/// What `config` offers on the network, for the owner's page.
#[must_use]
pub fn shares(config: &Config) -> Vec<Share> {
    let port = |zone: &str| {
        let mut nfs = config
            .listeners
            .iter()
            .filter(|l| l.protocol == Protocol::Nfs);
        nfs.find(|l| l.zones.iter().any(|z| z == zone))
            .map(|l| l.port)
    };
    let zone = |name: &String| ShareZone {
        name: name.clone(),
        addresses: config
            .zones
            .iter()
            .filter(|z| z.name == *name)
            .flat_map(|z| &z.cidrs)
            .map(ToString::to_string)
            .collect(),
        neronet_uids: config
            .neronet
            .as_ref()
            .filter(|n| n.zone == *name)
            .map(|n| n.people.iter().map(|p| p.uid).collect()),
        port: port(name),
    };
    let share = |e: &ExportConfig| Share {
        name: e.name.clone(),
        dataset: e.dataset.clone(),
        path: e.path.clone(),
        zones: e.zones.iter().map(zone).collect(),
        root_squash: e.root_squash,
        all_squash: e.all_squash,
    };
    config.exports.iter().map(share).collect()
}

/// The result of a closure on the blocking pool; `None` if it panicked.
fn flatten<T>(done: Option<Result<T>>) -> Result<T> {
    done.unwrap_or_else(|| Err(panicked()))
}

fn not_found(caller: &Caller) -> Refusal {
    caller.refuse(
        StatusCode::NOT_FOUND,
        "not_found",
        "this server has nothing at that path",
        "Use a `nerofs` command of the same version as the server.",
    )
}

fn accounting_off(caller: &Caller, slot: &Slot) -> Refusal {
    let name = slot.dataset.name();
    caller.refuse(
        StatusCode::CONFLICT,
        "quota_accounting_off",
        format!("quotas are off for dataset {name}, so nothing is counted"),
        format!("Turn them on first: nerofs quota on {name}"),
    )
}

fn require_accounting(caller: &Caller, slot: &Slot) -> Answer<()> {
    match slot.dataset.quota_accounting() {
        Ok(true) => Ok(()),
        Ok(false) => Err(accounting_off(caller, slot)),
        Err(e) => Err(caller.engine_error(slot.dataset.name(), &e)),
    }
}

/// `after` and `limit`, each at most once and nothing else.
fn page_query(caller: &Caller, query: Option<&str>) -> Answer<(Option<Subject>, usize)> {
    let (mut after, mut limit) = (None, None);
    for pair in query
        .unwrap_or_default()
        .split('&')
        .filter(|p| !p.is_empty())
    {
        match pair.split_once('=') {
            Some(("after", v)) if after.is_none() => {
                let subject = v.parse().map_err(|_| {
                    caller.bad_request("after must be dataset, user-<uid> or group-<gid>")
                })?;
                after = Some(subject);
            }
            Some(("limit", v)) if limit.is_none() => {
                let n = v.parse().ok().filter(|n| (1..=MAX_PAGE).contains(n));
                limit = Some(n.ok_or_else(|| {
                    caller.bad_request(format!("limit must be a number from 1 to {MAX_PAGE}"))
                })?);
            }
            _ => return Err(caller.bad_request("the parameters are after and limit, once each")),
        }
    }
    Ok((after, limit.unwrap_or(MAX_PAGE)))
}

async fn read_body<T: DeserializeOwned>(caller: &Caller, body: Incoming) -> Answer<T> {
    decode(caller, &read_bytes(caller, body).await?)
}

/// For requests without options: no body, or `{}`.
async fn no_options(caller: &Caller, body: Incoming) -> Answer<()> {
    let bytes = read_bytes(caller, body).await?;
    if !bytes.is_empty() {
        decode::<NoOptions>(caller, &bytes)?;
    }
    Ok(())
}

fn decode<T: DeserializeOwned>(caller: &Caller, bytes: &[u8]) -> Answer<T> {
    serde_json::from_slice(bytes).map_err(|e| caller.bad_request(format!("bad body: {e}")))
}

async fn read_bytes(caller: &Caller, body: Incoming) -> Answer<Body> {
    let collected = tokio::time::timeout(
        REQUEST_TIMEOUT,
        Limited::new(body, MAX_BODY_BYTES).collect(),
    )
    .await;
    match collected {
        Ok(Ok(all)) => Ok(all.to_bytes()),
        Ok(Err(e)) if e.is::<http_body_util::LengthLimitError>() => {
            Err(caller.bad_request(format!("the body is longer than {MAX_BODY_BYTES} bytes")))
        }
        _ => Err(caller.bad_request("the body did not arrive")),
    }
}

/// What keeps the schedule from its work, and what to do; `None` if nothing is known to. `quiet`: it is wrong
/// enough that no run has ended for so long.
fn in_the_way(s: &SnapshotSample, dataset: &str, quiet: bool) -> Option<(&'static str, String)> {
    if let Some(trouble) = s.trouble.filter(|_| s.silent < SNAPSHOTS_SILENT) {
        return Some(trouble.explain(dataset, s.dated.as_deref()));
    }
    quiet.then(|| {
        (
            "its snapshots by schedule wait for other work that does not end",
            "An upload to the S3 store or a collection of unused data goes on for very long, or hangs. Look at \
             the store and the disks (dmesg shows errors), and at the server's log: journalctl -u nerofs"
                .to_owned(),
        )
    })
}

/// `about`: what is known of `dataset`.
fn told(code: AlertCode, since: i64, dataset: &str, about: Option<&Facts>) -> nerofs_api::Alert {
    let (message, next_step) = code.explain();
    let mut message = message.to_owned();
    let mut next_step = next_step.to_owned();
    let live = about.and_then(|f| f.live_snapshots).unwrap_or(0);
    match code {
        AlertCode::SnapshotsStopped => {
            let schedule = about.and_then(|f| f.snapshots.as_ref());
            // The alert is open, so it was quiet for long.
            let why = schedule.and_then(|s| in_the_way(s, dataset, s.quiet >= SNAPSHOTS_QUIET));
            if let Some((why, step)) = why {
                (message, next_step) = (why.to_owned(), step);
            }
        }
        AlertCode::ManyChanges => {
            let changes = about.and_then(|f| f.many_changes.as_ref());
            if let Some(told) = changes.and_then(|c| c.explain(dataset)) {
                (message, next_step) = told;
            }
        }
        AlertCode::LimitNear => {
            let limits = about.and_then(|f| f.limits.as_ref());
            if let Some(told) = limits.and_then(|l| l.explain_near(dataset)) {
                (message, next_step) = told;
            }
        }
        AlertCode::LimitGap => {
            let limits = about.and_then(|f| f.limits.as_ref());
            if let Some(told) = limits.and_then(|l| l.explain_gap(dataset)) {
                (message, next_step) = told;
            }
        }
        AlertCode::KeyCopyFailed => {
            let copy = about.and_then(|f| f.key_copy.as_ref());
            if let Some(KeyCopyState::Failing(why)) = copy.map(|k| &k.state) {
                let end = if why.ends_with('?') { "" } else { "." };
                next_step = format!("The reason: {why}{end} {next_step}");
            }
        }
        AlertCode::AuditBroken | AlertCode::AuditStopsChanges => {
            let audit = about.and_then(|f| f.audit.as_ref());
            if let Some((_, why)) = audit.and_then(|a| a.broken.as_ref()) {
                next_step = format!("The reason: {why}. {next_step}");
            }
        }
        AlertCode::DiskFull | AlertCode::DiskLow if live > 0 => {
            // Writing to a String cannot fail.
            let _ = write!(
                next_step,
                " If it is that of metadata_dir or data_dir: what you delete frees its room only when no snapshot holds it \
                 any more. Snapshots now: {live}. "
            );
            next_step.push_str(if about.and_then(|f| f.collects) == Some(false) {
                "And as long as gc_interval_secs = 0 in the server's configuration, no room for files comes back at all, \
                 also not when you delete snapshots. If you set that after restoring a backup, first check that your files \
                 are all there. If metadata_dir is full, deleting snapshots does help NeroFS go on, but this alert stays. The \
                 earlier versions that only they hold are then lost for good. To see them: sudo nerofs snapshot list "
            } else {
                "Deleting the oldest makes room, for files only an hour or two later. On the disk of metadata_dir only NeroFS can \
                 use it: files can be made and deleted again, but df and this alert do not change until the server is \
                 restarted. The earlier versions that only the deleted ones hold are lost for good. To see them: sudo nerofs \
                 snapshot list "
            });
            next_step.push_str(dataset);
        }
        _ => {}
    }
    nerofs_api::Alert {
        code: code.as_str().to_owned(),
        severity: code.severity().as_str().to_owned(),
        since,
        message,
        next_step,
    }
}

/// A dataset that refuses new files opens no more after a restart. So that nobody restarts the server
/// before saving what is new in it, every advice begins with that: a repair of a disk can end with a
/// restart too.
fn keep_from_restart(datasets: &mut [DatasetStatus]) {
    let refused = AlertCode::NewFilesRefused.as_str();
    let refusing = |d: &&DatasetStatus| d.alerts.iter().any(|a| a.code == refused);
    let names: Vec<_> = datasets.iter().filter(refusing).map(|d| &*d.name).collect();
    if names.is_empty() {
        return;
    }
    let first = format!(
        "First save what is new in {}: it stays closed after a restart, also after one by nerofs-backup. ",
        names.join(", ")
    );
    for d in datasets {
        let problems = d.problems.iter_mut().map(|p| &mut p.next_step);
        let alerts = d.alerts.iter_mut().filter(|a| a.code != refused);
        for step in problems.chain(alerts.map(|a| &mut a.next_step)) {
            step.insert_str(0, &first);
        }
    }
}

/// Name, identity and reason of a dataset that did not open; never its keys.
fn not_open(failed: &FailedDataset) -> DatasetStatus {
    DatasetStatus {
        name: failed.name.clone(),
        id: failed.id.map(|id| id.to_string()),
        state: DatasetState::NotOpen,
        problems: vec![Problem {
            code: "not_open".to_owned(),
            message: failed.error.to_string(),
            next_step: "Change nothing in its directories yet. Read docs/OPERATIONS.md, section 5.6; after \
                        the repair run: sudo systemctl restart nerofs"
                .to_owned(),
        }],
        space: None,
        quota_accounting: false,
        last_job: None,
        alerts: Vec::new(),
        key_copy: None,
        changes_watched: None,
    }
}

fn problem(cause: FailureCause) -> Problem {
    const RESTART: &str = "Read the server's log (journalctl -u nerofs), repair the cause, then run: \
                           sudo systemctl restart nerofs";
    let (message, next_step) = match cause {
        FailureCause::Journal => (
            "writing the journal failed, so no further change is accepted",
            "Check the disk of journal_dir and its free space. ",
        ),
        FailureCause::DataPlane => (
            "writing or reading the data files failed",
            "Check the disk of data_dir and its free space. ",
        ),
        FailureCause::Engine => (
            "reading or writing the metadata failed",
            "Check the disk of metadata_dir and its free space. ",
        ),
        FailureCause::Precondition => (
            "a change did not fit the stored state, so the server stopped changing this dataset",
            "Make a copy of the dataset before you go on. ",
        ),
        FailureCause::ReadOnlyFormat => {
            return Problem {
                code: cause_label(cause).to_owned(),
                message: "a newer NeroFS wrote this dataset; this version can only read it"
                    .to_owned(),
                next_step: "Install the newer version again and restart the server.".to_owned(),
            };
        }
    };
    Problem {
        code: cause_label(cause).to_owned(),
        message: message.to_owned(),
        next_step: format!("{next_step}{RESTART}"),
    }
}

const fn to_engine(subject: Subject) -> QuotaSubject {
    match subject {
        Subject::Dataset => QuotaSubject::Dataset,
        Subject::User(id) => QuotaSubject::User(id),
        Subject::Group(id) => QuotaSubject::Group(id),
    }
}

const fn from_engine(subject: QuotaSubject) -> Subject {
    match subject {
        QuotaSubject::Dataset => Subject::Dataset,
        QuotaSubject::User(id) => Subject::User(id),
        QuotaSubject::Group(id) => Subject::Group(id),
    }
}

fn from_status(s: QuotaStatus) -> Quota {
    Quota {
        subject: from_engine(s.subject),
        space_used: Bytes(s.usage.bytes),
        space_limit: s.limits.bytes.map(Bytes),
        files_used: s.usage.inodes,
        files_limit: s.limits.inodes,
        space_default: s.default.bytes.map(Bytes),
        files_default: s.default.inodes,
    }
}

const fn usage(u: QuotaUsage) -> Usage {
    Usage {
        space: Bytes(u.bytes),
        files: u.inodes,
    }
}

/// Limits for the log.
fn shown(limits: QuotaLimits) -> String {
    let text = |n: Option<u128>| n.map_or_else(|| "none".to_owned(), |n| n.to_string());
    format!(
        "bytes {} files {}",
        text(limits.bytes),
        text(limits.inodes.map(u128::from))
    )
}

#[cfg(test)]
#[allow(clippy::unwrap_used, reason = "a failure is a failed test")]
mod tests {
    use nerofs_api::{Alert, DatasetState, DatasetStatus};

    use super::{
        AlertCode, Change, Facts, FailureCause, JobAction, NeroNetState, NotTaken,
        SNAPSHOTS_SILENT, SPACES_PROGRAM_SOCKET, SnapshotSample, in_the_way, keep_from_restart,
        neronet_answer, problem, told,
    };

    #[test]
    fn the_record_gets_no_names_of_files_in_words() {
        let change = |action, values: &str| Change {
            action,
            subject: "s".to_owned(),
            values: values.to_owned(),
        };
        for action in [JobAction::SnapshotRecover.as_str(), "my_recover"] {
            assert_eq!(change(action, "id=1 path=/a").values_without_names(), "");
        }
        assert_eq!(change("scrub_start", "x").values_without_names(), "x");
    }

    #[test]
    fn an_alert_says_what_is_in_the_way_of_the_snapshots() {
        use crate::snapshots::SnapshotTrouble::*;

        let sample = |trouble, expires| SnapshotSample {
            trouble,
            dated: Some("auto-2031-01-01-0400Z".into()),
            expires,
            ..SnapshotSample::default()
        };
        let about = |live, collects, snapshots: Option<&SnapshotSample>| Facts {
            native: None,
            dataset: "main".into(),
            rooms: Vec::new(),
            backup: None,
            live_snapshots: Some(live),
            collects,
            snapshots: snapshots.cloned(),
            key_copy: None,
            audit: None,
            limits: None,
            many_changes: None,
            disks: None,
        };
        let stopped = |s: Option<&SnapshotSample>| {
            let about = about(3, Some(true), s);
            told(AlertCode::SnapshotsStopped, 5, "main", Some(&about))
        };
        let general = stopped(None);
        assert_eq!(
            (&*general.code, &*general.severity, general.since),
            ("snapshots-stopped", "warning", 5)
        );
        assert_eq!(stopped(Some(&sample(None, true))), general);
        let silent = SnapshotSample {
            quiet: std::time::Duration::from_secs(9 * 3600),
            ..sample(None, true)
        };
        assert!(stopped(Some(&silent)).next_step.contains("S3 store"));
        // An upload may take hours: as long as no alert is open, the list says nothing of it.
        assert!(in_the_way(&silent, "main", false).is_none());
        let silent = SnapshotSample {
            quiet: SNAPSHOTS_SILENT,
            silent: SNAPSHOTS_SILENT,
            ..sample(Some(Erasing), true)
        };
        assert!(stopped(Some(&silent)).next_step.contains("S3 store"));
        let mut said = vec![general.message];
        for (trouble, step) in [
            (FullPaused, "expire = true"),
            (FullWrongDate, "snapshot delete main auto-2031-01-01-0400Z"),
            (FullForNow, "journalctl"),
            (Full, "lower numbers"),
            (TooSoon, "timedatectl"),
            (Erasing, "journalctl"),
            (WrongDate, "snapshot delete main auto-2031-01-01-0400Z"),
            (NoRoom, "local_capacity_gib"),
            (Failed, "journalctl"),
        ] {
            let alert = stopped(Some(&sample(Some(trouble), true)));
            assert!(alert.next_step.contains(step), "{alert:?}");
            assert!(!said.contains(&alert.message), "{alert:?}");
            said.push(alert.message);
        }
        for code in [AlertCode::DiskLow, AlertCode::DiskFull] {
            let step = |live, collects| {
                told(code, 0, "main", Some(&about(live, collects, None))).next_step
            };
            assert!(!step(0, Some(true)).contains("snapshot") && !step(0, None).contains("gc_"));
            let good = step(7, Some(true));
            assert!(
                good.contains("now: 7.") && good.ends_with("snapshot list main"),
                "{good}"
            );
            // Then nobody is told to delete what brings nothing back.
            let paused = step(7, Some(false));
            assert!(
                paused.contains("gc_interval_secs = 0")
                    && !paused.contains("Deleting the oldest")
                    && paused.ends_with("snapshot list main"),
                "{paused}"
            );
        }
        let about = about(7, Some(true), Some(&sample(None, true)));
        let other = told(AlertCode::BackupLate, 0, "main", Some(&about));
        assert!(!other.next_step.contains("snapshot"));

        // Many changed files: the numbers and the snapshot, if they are known.
        let general = told(AlertCode::ManyChanges, 5, "main", Some(&about));
        assert!(general.message.contains("many of its older files"));
        let incident = crate::IncidentShown {
            since: 5,
            deleted: 214,
            rewritten: 0,
            replaced: 0,
            users: vec![1000],
            others: false,
            snapshots: vec![("auto-x".into(), true)],
            no_snapshot: None,
        };
        let about = Facts {
            many_changes: Some(crate::ManyChangesSample {
                incident: Some(incident),
                ..crate::ManyChangesSample::default()
            }),
            ..about
        };
        let known = told(AlertCode::ManyChanges, 5, "main", Some(&about));
        assert_eq!((&*known.severity, known.since), ("urgent", 5));
        assert!(known.message.starts_with("214 older files were deleted"));
        assert!(
            known.next_step.contains("Snapshot auto-x is kept")
                && known.next_step.contains("nerofs changes ok main"),
            "{known:?}"
        );
    }

    #[test]
    fn a_new_name_can_be_typed_again() {
        for good in ["a", "before-update", "2026_12.24", &"x".repeat(64)] {
            assert_eq!(super::check_new_name(good), Ok(()), "{good}");
        }
        let long = "x".repeat(65);
        for bad in [
            "",
            &long,
            "a b",
            "è",
            "-x",
            ".x",
            "a/b",
            "a\n",
            "auto-1",
            "Auto-x",
            "a@b",
            "a\u{202e}b",
        ] {
            assert!(super::check_new_name(bad).is_err(), "{bad:?}");
        }
    }

    #[test]
    fn nobody_is_sent_to_a_restart_before_saving_what_is_new() {
        let dataset = |name: &str, code: &str| DatasetStatus {
            name: name.to_owned(),
            id: None,
            state: DatasetState::ReadOnly,
            problems: vec![problem(FailureCause::Journal)],
            space: None,
            quota_accounting: false,
            last_job: None,
            alerts: vec![Alert {
                code: code.to_owned(),
                severity: "urgent".to_owned(),
                since: 0,
                message: String::new(),
                next_step: "x".to_owned(),
            }],
            key_copy: None,
            changes_watched: None,
        };
        let mut all = vec![dataset("a", "disk-full"), dataset("b", "disk-low")];
        let before = all.clone();
        keep_from_restart(&mut all);
        assert_eq!(all, before);
        // A restart is one for all datasets.
        all.push(dataset("c", "new-files-refused"));
        keep_from_restart(&mut all);
        for d in &all {
            let step = &d.problems.first().unwrap().next_step;
            assert!(step.starts_with("First save what is new in c:"), "{step}");
            let step = &d.alerts.first().unwrap().next_step;
            assert_eq!(step.starts_with("First save"), d.name != "c", "{step}");
        }
    }

    #[test]
    fn hints_name_the_program_that_brings_the_alerts() {
        let hint = |socket: &str, problem| {
            let state = NeroNetState {
                on: true,
                socket: Some(socket.into()),
                server: None,
                subjects: Vec::new(),
                taken_at: None,
                problem: Some(problem),
                leaving: None,
            };
            neronet_answer(state).problem.unwrap().next_step
        };
        for problem in [
            NotTaken::NoNode,
            NotTaken::Forbidden,
            NotTaken::Slow,
            NotTaken::Refused("x".to_owned()),
            NotTaken::Failed("x".to_owned()),
        ] {
            let without = hint(SPACES_PROGRAM_SOCKET, problem.clone());
            assert!(without.contains("nerofs-spaces"), "{without}");
            assert!(!without.contains("node"), "{without}");
            assert!(hint(nerofs_api::DEFAULT_NERONET_SOCKET, problem).contains("node"));
        }
        let looks = hint(SPACES_PROGRAM_SOCKET, NotTaken::NobodyLooks);
        assert!(looks.contains("nerofs status"), "{looks}");
    }
}
