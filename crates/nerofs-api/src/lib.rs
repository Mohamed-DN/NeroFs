// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Mohamed-DN and NeroFS contributors
// Additional permission under AGPL-3.0 section 7: NeroFS Plugin Exception 1.0 (LICENSE-EXCEPTION.md)

//! The management interface: the JSON that travels over the local admin channel (ADR-0020,
//! `plan/phase-3/WP-3A.2.md`). The server, the `nerofs` command and later a page for the owner share
//! these types.
//!
//! Status: **Experimental** for the local channel (status and quotas). The REST API with logins and
//! roles is **Planned** (Phase 4 step 4.1, `docs/MANAGEMENT_PLANE.md`).
//!
//! Rules: a field is added, never renamed or removed, below `/v1/`. Requests with a field the server
//! does not know are refused; a client ignores what it does not know in an answer. Sizes in bytes are
//! strings of digits ([`Bytes`]), because browsers round large JSON numbers.

pub mod audit;
pub mod backup;
pub mod disks;
pub mod my;
pub mod path;
pub mod permissions;
pub mod story;

use std::fmt;
use std::str::FromStr;

use serde::{Deserialize, Deserializer, Serialize, Serializer};

/// Where the packaged configuration puts the socket.
pub const DEFAULT_SOCKET: &str = "/run/nerofs/admin.sock";

/// Where a NeroNet node on the same host is expected to take alerts.
pub const DEFAULT_NERONET_SOCKET: &str = "/run/neronet/storage.sock";

/// Most lines in one [`QuotaPage`] and differences in one [`JobResult`].
pub const MAX_PAGE: usize = 1000;

/// A number of bytes, written as a string of decimal digits.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Default)]
pub struct Bytes(pub u128);

impl Serialize for Bytes {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        s.collect_str(&self.0)
    }
}

impl<'de> Deserialize<'de> for Bytes {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        let text = String::deserialize(d)?;
        // `parse` also takes a plus sign.
        if !text.bytes().all(|b| b.is_ascii_digit()) {
            return Err(serde::de::Error::custom(
                "bytes must be a string of decimal digits",
            ));
        }
        text.parse().map(Self).map_err(serde::de::Error::custom)
    }
}

/// Whose usage and limits: written `dataset`, `user-1000` or `group-1000`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Subject {
    /// The whole dataset.
    Dataset,
    /// Everything one uid owns.
    User(u32),
    /// Everything one gid owns.
    Group(u32),
}

impl fmt::Display for Subject {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Dataset => f.write_str("dataset"),
            Self::User(id) => write!(f, "user-{id}"),
            Self::Group(id) => write!(f, "group-{id}"),
        }
    }
}

/// A text that is not a [`Subject`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BadSubject;

impl fmt::Display for BadSubject {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("expected dataset, user-<uid> or group-<gid>")
    }
}

impl std::error::Error for BadSubject {}

impl FromStr for Subject {
    type Err = BadSubject;

    fn from_str(s: &str) -> Result<Self, BadSubject> {
        let id = |digits: &str| {
            let id: u32 = digits.parse().map_err(|_| BadSubject)?;
            // One spelling for each subject: no sign, no leading zeros.
            (id.to_string() == digits).then_some(id).ok_or(BadSubject)
        };
        match s.split_once('-') {
            None if s == "dataset" => Ok(Self::Dataset),
            Some(("user", digits)) => id(digits).map(Self::User),
            Some(("group", digits)) => id(digits).map(Self::Group),
            _ => Err(BadSubject),
        }
    }
}

impl Serialize for Subject {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        s.collect_str(self)
    }
}

impl<'de> Deserialize<'de> for Subject {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        String::deserialize(d)?
            .parse()
            .map_err(serde::de::Error::custom)
    }
}

/// The body of every answer that is not a success.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ErrorReply {
    /// What went wrong.
    pub error: ApiError,
}

/// Why a request was refused or failed.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ApiError {
    /// Stable, for programs.
    pub code: String,
    /// One sentence for a person.
    pub message: String,
    /// What to do about it.
    pub next_step: String,
    /// The request, as the server's log names it. Empty if no server answered.
    pub request_id: String,
}

/// `GET /v1/status`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Status {
    /// Version of the server.
    pub version: String,
    /// Seconds since the admin channel opened, which is when the server was ready.
    pub uptime_seconds: u64,
    /// The configured datasets: those that are open, then those that did not open.
    pub datasets: Vec<DatasetStatus>,
    /// When the server last looked for alerts, in seconds since 1970; 0 if it does not look, `None` from a
    /// server that knows no alerts. If this is old, no alert means nothing.
    #[serde(default)]
    pub alerts_checked_at: Option<i64>,
}

/// `GET /v1/overview`: everything the owner's page shows about the server, in one answer that asks as
/// little of the disks as [`Status`] does.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Overview {
    /// As `GET /v1/status` gives it.
    pub status: Status,
    /// What the last look for alerts learned about each configured dataset; empty if nobody looks.
    pub places: Vec<Places>,
    /// The folders that are offered on the network.
    pub shares: Vec<Share>,
    /// Whose number is whose among the file spaces, as the server last read them; empty without any, and from an
    /// older server.
    #[serde(default)]
    pub spaces: Vec<SpaceName>,
    /// The backups that the last check found; `None` if nobody checks them, and from an older server.
    #[serde(default)]
    pub backups: Option<Backups>,
}

/// All backups of this server on the backup disk, as the last check found them.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Backups {
    /// When the check ran, in seconds since 1970.
    pub checked_at: u64,
    /// Room on the backup disk; `None` if it was not there.
    pub disk: Option<Space>,
    /// Whether one is made every night; `None` if nobody knows.
    pub nightly: Option<bool>,
    /// When the next one begins, if that is known.
    pub next_at: Option<u64>,
    /// When the one began that was not finished at the time of the check.
    pub unfinished_since: Option<u64>,
    /// How many directories have the name of a backup and are not a complete one.
    pub unreadable: u64,
    /// The newest first.
    pub made: Vec<BackupMade>,
    /// How many older ones there are beside these.
    pub older: u64,
}

/// One backup.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BackupMade {
    /// When it was made, in seconds since 1970.
    pub made_at: u64,
    /// When it last passed its drill; `None` if it never did, which says nothing good.
    pub proven_at: Option<u64>,
    /// Whether it was made without a stop of the server.
    pub live: bool,
    /// How large all of it is. Live ones share files, so together they take less.
    pub size: Bytes,
    /// The datasets of this server that it holds.
    pub datasets: Vec<String>,
    /// How many of its files were found damaged on the backup disk.
    pub damaged_files: u64,
    /// How many files were damaged already on the server when it was made.
    pub damaged_before: u64,
}

/// A file space in [`Overview`]: only what it is called. [`FileSpace`] has the rest.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SpaceName {
    /// The name people see, often that of a person.
    pub name: String,
    /// The user id that owns the files.
    pub id: u32,
    /// Whether it can be used.
    pub open: bool,
}

/// Where a dataset keeps its things, and its backup.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Places {
    /// The name of the dataset.
    pub dataset: String,
    /// Room for the journal; `None` if the disk has not said.
    pub journal: Option<Space>,
    /// Room for the metadata.
    pub metadata: Option<Space>,
    /// Room for the files.
    pub data: Option<Space>,
    /// `None` if the server knows nothing about backups.
    pub backup: Option<BackupState>,
    /// How many snapshots hold what is changed or deleted since; `None` from a server that does not say.
    #[serde(default)]
    pub snapshots: Option<u64>,
    /// Whether room of deleted files comes back (`gc_interval_secs` is not 0); `None` if the server does not say.
    #[serde(default)]
    pub collects: Option<bool>,
    /// What its disks say about themselves; `None` if nobody has asked them lately.
    #[serde(default)]
    pub disks: Option<DiskHealth>,
    /// Whether its files lie on the disk as they are (native mode): then it has no snapshots, and only a backup
    /// with a stop saves it. `None` if it is closed, and from a server that does not say.
    #[serde(default)]
    pub native: Option<bool>,
}

/// How many disks under a dataset said what about themselves. None of them says that a disk is good: many fail
/// without a word before.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct DiskHealth {
    /// When they were asked, in seconds since 1970.
    pub checked_at: u64,
    /// Those that expect to fail, or count new errors.
    pub warns: u32,
    /// Those that say nothing bad.
    pub quiet: u32,
    /// Those that say nothing at all, for example in a virtual machine.
    pub unknown: u32,
}

/// The backup of a dataset, as the last check of the backups found it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct BackupState {
    /// When the check ran, in seconds since 1970.
    pub checked_at: u64,
    /// How old a backup may be, in seconds.
    pub max_age_seconds: u64,
    /// When the newest one was made that passed its drill; `None` without one.
    pub proven_at: Option<u64>,
}

/// A folder that is offered on the network.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Share {
    /// Clients mount `/<name>`.
    pub name: String,
    /// The dataset it is in.
    pub dataset: String,
    /// The folder in the dataset.
    pub path: String,
    /// From where it can be reached. Everybody else is refused.
    pub zones: Vec<ShareZone>,
    /// Whether root of a client counts as nobody.
    pub root_squash: bool,
    /// Whether every client user counts as one account.
    pub all_squash: bool,
}

/// A network from which a [`Share`] can be reached.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ShareZone {
    /// Its configured name.
    pub name: String,
    /// Its addresses, as prefixes.
    pub addresses: Vec<String>,
    /// The uids that NeroNet may vouch for there. `None` for a network where the client says who it is.
    pub neronet_uids: Option<Vec<u32>>,
    /// The port of the NFS listener for this zone. Without one nobody can reach the share from it.
    pub port: Option<u16>,
}

/// Whether a dataset works.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DatasetState {
    /// Reads and writes.
    Writable,
    /// Refuses changes until the server restarts; `problems` says why.
    ReadOnly,
    /// Did not open when the server started, and is not served; `problems` says why.
    NotOpen,
    /// Being closed, because the server stops.
    Closed,
    /// Something a newer server knows. A server never sends it.
    #[serde(other)]
    Unknown,
}

/// One dataset in [`Status`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DatasetStatus {
    /// Its name in the configuration.
    pub name: String,
    /// Its identity, as metrics show it; `None` if it did not open and the identity cannot be read.
    pub id: Option<String>,
    /// Whether it works.
    pub state: DatasetState,
    /// Why it does not accept changes; empty while it does.
    pub problems: Vec<Problem>,
    /// Room on the file system of the data directory; `None` if the disk did not answer in time.
    pub space: Option<Space>,
    /// Whether usage is counted and limits apply.
    pub quota_accounting: bool,
    /// The last piece of longer work since the server started, for example a count.
    pub last_job: Option<Job>,
    /// What needs the owner now.
    #[serde(default)]
    pub alerts: Vec<Alert>,
    /// The copy of its keys; `None` if it has no keys that the server could copy, or if it is not open.
    #[serde(default)]
    pub key_copy: Option<KeyCopy>,
    /// Whether somebody looks for many files changed at once (`[dataset.many_changes]`): without it, no alert
    /// `many-changes` means nothing. `None` if it is not open, and from an older server.
    #[serde(default)]
    pub changes_watched: Option<bool>,
}

/// The copy of the keys of an encrypted dataset. Without it a backup does not open.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct KeyCopy {
    /// `none`, `given-up`, `waiting`, `good` or `failing`. A newer server may send others.
    pub state: String,
    /// What that means.
    pub message: String,
    /// What to do about it; empty if there is nothing to do.
    pub next_step: String,
    /// When a root key that is kept elsewhere last opened it, in seconds since 1970.
    pub root_key_checked_at: Option<i64>,
}

/// Something about a dataset that needs its owner.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Alert {
    /// Stable, for example `disk-full`. A newer server may send codes that are not known here.
    pub code: String,
    /// `urgent`: files cannot be written or may be lost. `warning`: it becomes urgent if nobody acts.
    /// `notice`: good to know.
    pub severity: String,
    /// When it began, in seconds since 1970, by the clock of the server.
    pub since: i64,
    /// One sentence for a person.
    pub message: String,
    /// What to do about it.
    pub next_step: String,
}

/// Whether the alerts go to the NeroNet node on this host, and how that goes.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NeroNetAlerts {
    /// Whether they do.
    pub enabled: bool,
    /// The node's socket; absent if it was never turned on.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub socket: Option<String>,
    /// The id that NeroNet shows for this server.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub server: Option<String>,
    /// Which dataset each other id stands for. NeroNet never gets the names.
    pub datasets: Vec<NeroNetSubject>,
    /// When the node last took the list, in seconds since 1970; absent if it has not since it was turned
    /// on or the server started. If it is off: when the node was told so.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub taken_at: Option<i64>,
    /// Why the last attempt failed; if it is off, why the node could not be told. `code`: `no_node`,
    /// `forbidden`, `slow`, `refused`, `failed`, `nobody_looks`, or `unread` if the setting is not known.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub problem: Option<Problem>,
    /// The socket of a node that is still to be told that no more lists come. The server keeps trying.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub leaving: Option<String>,
}

/// A dataset and the id that stands for it in NeroNet.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NeroNetSubject {
    /// The name in the configuration.
    pub name: String,
    /// The id.
    pub id: String,
}

/// Turns the alerts to NeroNet on or off.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NeroNetSetting {
    /// Whether they go there.
    pub enabled: bool,
    /// The node's socket. Without it the one of before, or [`DEFAULT_NERONET_SOCKET`].
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub socket: Option<String>,
}

/// One reason why a dataset does not accept changes.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Problem {
    /// Stable: `journal`, `data_plane`, `engine`, `precondition`, `read_only_format` or `not_open`.
    pub code: String,
    /// One sentence for a person.
    pub message: String,
    /// What to do about it.
    pub next_step: String,
}

/// Room for data.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct Space {
    /// Size of the file system.
    pub total_bytes: Bytes,
    /// What NeroFS may still use.
    pub available_bytes: Bytes,
}

/// Usage and limits of one subject.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct Quota {
    /// Whose.
    pub subject: Subject,
    /// Logical size of what it owns.
    pub space_used: Bytes,
    /// `None` without a limit.
    pub space_limit: Option<Bytes>,
    /// Files, folders and links it owns.
    pub files_used: u64,
    /// `None` without a limit.
    pub files_limit: Option<u64>,
    /// The limit that holds because this user has none of their own (`[dataset.default_limits]`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub space_default: Option<Bytes>,
    /// The same for files.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub files_default: Option<u64>,
}

/// `GET /v1/datasets/{name}/quotas`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct QuotaPage {
    /// The dataset, then users, then groups, each by ascending number.
    pub quotas: Vec<Quota>,
    /// Pass it as `after` to get the next page; `None` on the last one.
    pub next: Option<Subject>,
}

/// `PATCH /v1/datasets/{name}/quotas/{subject}`: an absent field keeps its limit, `null` removes it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LimitsPatch {
    /// The most bytes the subject may use.
    #[serde(
        default,
        deserialize_with = "present",
        skip_serializing_if = "Option::is_none"
    )]
    pub space_limit: Option<Option<Bytes>>,
    /// The most files, folders and links it may own.
    #[serde(
        default,
        deserialize_with = "present",
        skip_serializing_if = "Option::is_none"
    )]
    pub files_limit: Option<Option<u64>>,
}

/// Tells `null` (`Some(None)`) from an absent field, which gets the default.
fn present<'de, T, D>(d: D) -> Result<Option<T>, D::Error>
where
    T: Deserialize<'de>,
    D: Deserializer<'de>,
{
    T::deserialize(d).map(Some)
}

/// The answer to a [`LimitsPatch`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct QuotaChange {
    /// As it was.
    pub before: Quota,
    /// As it is now.
    pub after: Quota,
}

/// `GET /v1/spaces`: the file spaces of single persons (ADR-0023).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SpaceList {
    /// By name, closed ones included.
    pub spaces: Vec<FileSpace>,
    /// Most spaces there can be.
    pub max_spaces: u32,
    /// The largest limit of one space.
    pub max_space: Bytes,
    /// What the limits of all may add up to.
    pub max_total: Bytes,
    /// What they add up to now.
    pub promised: Bytes,
}

/// A directory with a user id, a limit and an export of its own. (Room on a disk is [`Space`].)
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FileSpace {
    /// The name people see. An open space has it alone; closed ones may share it.
    pub name: String,
    /// The user id that owns the files. No other space ever gets it.
    pub id: u32,
    /// Whether it can be used. A closed one keeps its files.
    pub open: bool,
    /// The NFS export of an open space.
    pub export: Option<String>,
    /// Logical size of the files.
    pub space_used: Bytes,
    /// The most they may have.
    pub space_limit: Bytes,
    /// Files, folders and links.
    pub files_used: u64,
    /// The most there may be. It follows from `space_limit`.
    pub files_limit: u64,
}

/// `POST /v1/spaces`. Asked twice, it makes one space.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SpaceCreate {
    /// 2 to 20 small letters, digits and `-`, beginning with a letter.
    pub name: String,
    /// The most bytes it may hold.
    pub space_limit: Bytes,
    /// Make it although a closed space has the name. On the admin socket only.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub beside_closed: bool,
}

/// `PATCH /v1/spaces/{name}`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SpaceLimit {
    /// Which space of that name. The socket for spaces needs it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub id: Option<u32>,
    /// The most bytes it may hold from now on.
    pub space_limit: Bytes,
}

/// `POST /v1/spaces/{name}/close` and `/open`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SpaceWhich {
    /// Which space of that name. The socket for spaces needs it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub id: Option<u32>,
}

/// The answer to every change of a space.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SpaceChange {
    /// As it is now.
    pub space: FileSpace,
    /// Whether this request changed it; `false` if it was so already.
    pub changed: bool,
}

/// `PUT /v1/datasets/{name}/quota-accounting`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct QuotaAccounting {
    /// Whether usage is counted.
    pub enabled: bool,
}

/// The body of a `POST` that has nothing to say: `{}`, or no body at all. An option that this server
/// does not know is an error instead of being ignored.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NoOptions {}

/// `GET /v1/datasets/{name}/snapshots`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SnapshotList {
    /// In the order in which they were taken, the oldest first.
    pub snapshots: Vec<Snapshot>,
    /// As many as a dataset can have.
    pub most: u64,
    /// Whether unused data is collected. If not, deleting a snapshot frees no room for files.
    pub collects: bool,
    /// `None` if none is taken by schedule.
    pub schedule: Option<SnapshotPlan>,
}

/// The whole dataset as it was at one moment.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Snapshot {
    /// Never given twice in a dataset. Digits, but larger than what a browser can count exactly.
    pub id: String,
    /// Its name; no two snapshots of a dataset have the same.
    pub name: String,
    /// When it was taken, in seconds since 1970, by the clock of that moment.
    pub taken_at: i64,
    /// Who took it.
    pub taken_by: SnapshotOrigin,
    /// It cannot be deleted before this time, in seconds since 1970; `None` without a hold.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub held_until: Option<i64>,
    /// The schedule does not need it and removes it in time.
    #[serde(default)]
    pub goes: bool,
    /// The schedule took it, and somebody wants to keep it: it stays until a person deletes it.
    #[serde(default)]
    pub kept: bool,
}

/// Who took a [`Snapshot`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SnapshotOrigin {
    /// A person. It stays until a person deletes it.
    Manual,
    /// The schedule.
    Schedule,
    /// An alarm.
    Alarm,
    /// A backup.
    Backup,
    /// A restore, of the state before it.
    BeforeRestore,
    /// Something a newer server knows. A server never sends it.
    #[serde(other)]
    Unknown,
}

/// `GET /v1/datasets/{name}/scrub`: the check of the stored data. Times are seconds since 1970, by the clock of
/// the server.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Scrub {
    /// What the check does now.
    pub activity: ScrubActivity,
    /// Seconds until a stopped check goes on by itself; only for [`ScrubActivity::Stopped`].
    pub resumes_in_seconds: Option<u64>,
    /// Whether the dataset is checked by itself.
    pub enabled: bool,
    /// Days in which everything on the local disks is checked once.
    pub interval_days: u32,
    /// The most that is read in one second, in MiB.
    pub max_mib_per_second: u32,
    /// Whether changed contents of files can be recognized. `false` for plain files: they have no checksum.
    pub contents_checked: bool,
    /// Bytes in the S3 store, which a full check reads; `None` without a store.
    pub s3_bytes: Option<Bytes>,
    /// Each part of the dataset.
    pub checks: Vec<ScrubCheck>,
    /// Confirmed damage that is not repaired.
    pub damaged: u64,
    /// There is more damage than the server can note.
    pub damage_incomplete: bool,
    /// Parts that could not be judged, because reads failed or differed.
    pub unclear: u64,
    /// The disk of the data directory answered no read of the check.
    pub disk_silent: bool,
    /// A part was not checked completely for two intervals.
    pub late: bool,
    /// When something was last repaired.
    pub last_repaired_at: Option<i64>,
}

/// What a [`Scrub`] does.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ScrubActivity {
    /// Something is being checked.
    Running,
    /// Nothing is due.
    Idle,
    /// Stopped with a command.
    Stopped,
    /// Switched off in the configuration, and nobody started it.
    Off,
    /// The dataset is read-only, so nothing is checked until the server starts again.
    ReadOnly,
    /// Something a newer server knows. A server never sends it.
    #[serde(other)]
    Unknown,
}

/// The snapshots that are taken by schedule, `[dataset.snapshots]` in the configuration.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SnapshotPlan {
    /// So many hours keep their last one.
    pub hourly: u32,
    /// So many days.
    pub daily: u32,
    /// So many weeks.
    pub weekly: u32,
    /// So many months.
    pub monthly: u32,
    /// Whether old ones are removed at all.
    pub expires: bool,
    /// None is taken before this time, in seconds since 1970, and none while nothing changes.
    pub next_not_before: Option<i64>,
    /// When it last did all it had to; `None` if it has not since the server started.
    pub last_success: Option<i64>,
    /// What is in its way.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub problem: Option<Problem>,
}

/// `POST /v1/datasets/{name}/snapshots`: takes one now. The answer is a [`Job`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SnapshotCreate {
    /// 1 to 64 letters without accents, digits, `-`, `_` and `.`, beginning with a letter or digit; not `auto-...`,
    /// which is how the schedule calls its own.
    pub name: String,
}

/// `DELETE /v1/datasets/{name}/snapshots/{id}`. The answer is a [`Job`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SnapshotDelete {
    /// `DATASET@NAME`, so that a wrong id deletes nothing.
    pub confirm: String,
}

/// `POST /v1/datasets/{name}/snapshots/{id}/keep`: whether the schedule leaves one of its own alone. The answer is a
/// [`Job`]; its result has `changed` false for one that no schedule took, which stays anyway.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SnapshotKeep {
    /// `false` gives it back to the schedule, which removes it when it does not need it.
    pub keep: bool,
}

/// `POST /v1/datasets/{name}/changes-ok`: the many changes that the alert `many-changes` tells of were meant. The alert ends.
/// The answer is a [`Job`]; its result has `changed` false if there was no such alert, and its `snapshots` as they are now.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ChangesOk {
    /// `false` gives its snapshots back to the schedule, except those that somebody else had kept.
    pub keep: bool,
}

/// `POST /v1/datasets/{name}/snapshots/{id}/recover`: copies a file or folder back. Nothing that exists is
/// replaced; the answer says under which name the copy is.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SnapshotRecover {
    /// The file or folder in the snapshot, from the top of the dataset ([`path`]).
    pub path: String,
    /// An existing folder to put it in; without it, the one it was in.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub to: Option<String>,
}

/// What something in a folder is.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FileKind {
    /// A file.
    File,
    /// A folder.
    Folder,
    /// A symbolic link.
    Link,
    /// A pipe, socket or device, or something a newer server knows.
    #[serde(other)]
    Other,
}

/// `GET /v1/datasets/{name}/snapshots/{id}/folder?path=`: what a folder held, in no order.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FolderPage {
    /// Its entries, at most as many as asked for.
    pub entries: Vec<FolderEntry>,
    /// To be sent as `after` for the next page; `None` on the last.
    pub next: Option<String>,
}

/// One entry of a [`FolderPage`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FolderEntry {
    /// Its name ([`path::encode_name`]).
    pub name: String,
    /// What it is.
    pub kind: FileKind,
    /// Size of a file; number of entries of a folder.
    pub size: Bytes,
    /// When its content last changed, in Unix seconds.
    pub changed_at: i64,
}

/// `GET /v1/datasets/{name}/versions?path=`: what a path held in the snapshots, the newest first.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct VersionList {
    /// Snapshots next to each other with the same version count as one.
    pub versions: Vec<PathVersion>,
}

/// One version in a [`VersionList`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PathVersion {
    /// What it was.
    pub kind: FileKind,
    /// Size of a file; number of entries of a folder.
    pub size: Bytes,
    /// When its content last changed, in Unix seconds.
    pub changed_at: i64,
    /// The newest snapshot with it.
    pub newest: Snapshot,
    /// The oldest one.
    pub oldest: Snapshot,
    /// Whether it is what is there today.
    pub current: bool,
}

/// A part of a dataset in [`Scrub`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ScrubCheck {
    /// `data`, `s3` (without reading the objects), `s3_full`, `file_lists`, `journal`, `metadata` or
    /// `name_index`. A newer server may send others.
    pub part: String,
    /// It has begun and not ended.
    pub running: bool,
    /// When it began, or the last one did.
    pub started_at: Option<i64>,
    /// When the last complete one ended.
    pub completed_at: Option<i64>,
    /// What was found: by the running one so far, else by the last one.
    pub result: Option<ScrubResult>,
}

/// What a [`ScrubCheck`] found.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ScrubResult {
    /// Everything was read and is intact.
    Intact,
    /// Damage was found.
    Damaged,
    /// Damage was found and is repaired by now.
    Repaired,
    /// No damage was found, but not everything could be judged.
    Unclear,
    /// There is nothing to compare with.
    NotCheckable,
    /// Something a newer server knows. A server never sends it.
    #[serde(other)]
    Unknown,
}

/// `POST /v1/datasets/{name}/scrub/start`: no body, or this.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ScrubStart {
    /// Also reads every object in the S3 store completely. The store may charge for it.
    #[serde(default)]
    pub s3_full: bool,
}

/// What a [`Job`] does.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum JobAction {
    /// Counts the dataset and turns accounting on.
    QuotaOn,
    /// Turns accounting off.
    QuotaOff,
    /// Counts again and replaces the counters.
    QuotaRepair,
    /// Counts again and compares.
    QuotaCheck,
    /// Takes a snapshot.
    SnapshotCreate,
    /// Deletes a snapshot.
    SnapshotDelete,
    /// Keeps a snapshot from the schedule, or gives it back.
    SnapshotKeep,
    /// Copies a file or folder of a snapshot back.
    SnapshotRecover,
    /// Ends the alert about many changed files.
    ChangesOk,
    /// Looks whether the record of who changed what is whole.
    AuditVerify,
    /// Makes or removes an image of the dataset for a backup.
    BackupImage,
    /// Something a newer server knows. A server never sends it.
    #[serde(other)]
    Unknown,
}

impl JobAction {
    /// The name in JSON and in the log.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::QuotaOn => "quota_on",
            Self::QuotaOff => "quota_off",
            Self::QuotaRepair => "quota_repair",
            Self::QuotaCheck => "quota_check",
            Self::SnapshotCreate => "snapshot_create",
            Self::SnapshotDelete => "snapshot_delete",
            Self::SnapshotKeep => "snapshot_keep",
            Self::SnapshotRecover => "snapshot_recover",
            Self::ChangesOk => "changes_ok",
            Self::AuditVerify => "audit_verify",
            Self::BackupImage => "backup_image",
            Self::Unknown => "unknown",
        }
    }
}

/// How far a [`Job`] is.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum JobState {
    /// Not finished. It goes on when nobody asks.
    Running,
    /// Finished; `result` says how.
    Done,
    /// Failed; `error` says why.
    Failed,
    /// Something a newer server knows. A server never sends it.
    #[serde(other)]
    Unknown,
}

/// Work that may take long. The server remembers the last few of each dataset until it stops.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Job {
    /// Its id: the request that started it.
    pub id: String,
    /// What it does.
    pub action: JobAction,
    /// How far it is.
    pub state: JobState,
    /// Only for [`JobState::Done`].
    pub result: Option<JobResult>,
    /// Only for [`JobState::Failed`].
    pub error: Option<ApiError>,
}

/// The keys that an image of an encrypted dataset needs, as `nerofs-server key-copy save` prints them.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ImageKeys {
    /// The id of the dataset.
    pub dataset_id: String,
    /// The wrapping epoch.
    pub epoch: u64,
    /// Hash of the key store.
    pub hash: String,
    /// Domains with a key.
    pub live: Vec<String>,
    /// Domains whose key was deleted.
    pub erased: Vec<String>,
}

#[expect(clippy::trivially_copy_pass_by_ref, reason = "serde asks so")]
const fn is_zero(n: &u64) -> bool {
    *n == 0
}

/// An image of a dataset at one moment, on its own disks, for a backup
/// (`POST /v1/datasets/{name}/backup-image`, on the administrator's socket only).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BackupImage {
    /// 32 hex digits.
    pub id: String,
    /// The last change that it has.
    pub lsn: u64,
    /// When it was taken, in seconds since 1970.
    pub taken: i64,
    /// Its metadata directory.
    pub metadata_dir: String,
    /// Its journal directory.
    pub journal_dir: String,
    /// Its data directory.
    pub data_dir: String,
    /// Pack files in it.
    pub packs: u64,
    /// Their size in bytes.
    pub pack_bytes: u64,
    /// Size of its metadata file in bytes.
    pub metadata_bytes: u64,
    /// Pieces of file data that are damaged in the dataset, as far as the server knows, and so in the image.
    #[serde(default, skip_serializing_if = "is_zero")]
    pub damaged_chunks: u64,
    /// Files, today's and those of snapshots, of which nobody can say any more where their data is.
    #[serde(default, skip_serializing_if = "is_zero")]
    pub damaged_files: u64,
    /// Only for an encrypted dataset.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub keys: Option<ImageKeys>,
    /// Only for an encrypted dataset: when a root key from elsewhere last opened the key copies, in seconds since
    /// 1970, or `null`.
    #[serde(
        default,
        deserialize_with = "present",
        skip_serializing_if = "Option::is_none"
    )]
    pub root_key_checked: Option<Option<i64>>,
}

/// What a [`Job`] did or found.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct JobResult {
    /// Whether something was changed. `false` when accounting already was as asked.
    pub changed: bool,
    /// The first [`MAX_PAGE`] counters that are wrong ([`JobAction::QuotaCheck`]).
    pub differences: Vec<Difference>,
    /// How many are wrong.
    pub differences_total: u64,
    /// The snapshot that was taken, deleted or read.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub snapshot: Option<Snapshot>,
    /// The image that was made ([`JobAction::BackupImage`]).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub image: Option<BackupImage>,
    /// The snapshots of the alert that ended, the oldest first ([`JobAction::ChangesOk`]).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub snapshots: Vec<Snapshot>,
    /// What was brought back ([`JobAction::SnapshotRecover`]).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub recovered: Option<RecoveredPath>,
    /// What is known of the two records ([`JobAction::AuditVerify`]).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub audit: Vec<audit::AuditCheck>,
}

/// A copy of an old file or folder, beside what is there today.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RecoveredPath {
    /// Where it is now ([`path`]).
    pub path: String,
    /// Files and links.
    pub files: u64,
    /// Folders.
    pub folders: u64,
    /// Size of the files.
    pub bytes: Bytes,
    /// Pipes, sockets and devices, which are not copied.
    pub left_out: u64,
    /// Files and folders that others could open and that only the owner can open in the copy.
    pub owner_only: u64,
}

/// A counter that does not match the files.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct Difference {
    /// Whose counter.
    pub subject: Subject,
    /// The counter; `None` if there is none.
    pub stored: Option<Usage>,
    /// What the files add up to; `None` if it owns nothing.
    pub counted: Option<Usage>,
}

/// Space and number of files.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct Usage {
    /// Logical size.
    pub space: Bytes,
    /// Files, folders and links.
    pub files: u64,
}

#[cfg(test)]
#[allow(clippy::unwrap_used, reason = "a failure is a failed test")]
mod tests {
    use super::{Bytes, DatasetState, JobAction, JobState, LimitsPatch, SnapshotOrigin, Subject};

    #[test]
    fn a_newer_server_is_still_understood() {
        let new = "\"from_the_future\"";
        assert_eq!(
            serde_json::from_str::<DatasetState>(new).unwrap(),
            DatasetState::Unknown
        );
        assert_eq!(
            serde_json::from_str::<JobAction>(new).unwrap(),
            JobAction::Unknown
        );
        assert_eq!(
            serde_json::from_str::<JobState>(new).unwrap(),
            JobState::Unknown
        );
        assert_eq!(
            serde_json::from_str::<SnapshotOrigin>(new).unwrap(),
            SnapshotOrigin::Unknown
        );
    }

    #[test]
    fn a_patch_tells_absent_from_null() {
        let patch = |s: &str| serde_json::from_str::<LimitsPatch>(s);
        assert_eq!(patch("{}").unwrap(), LimitsPatch::default());
        let p = patch(r#"{"space_limit": null}"#).unwrap();
        assert_eq!((p.space_limit, p.files_limit), (Some(None), None));
        let p = patch(r#"{"space_limit": "7", "files_limit": 3}"#).unwrap();
        assert_eq!(p.space_limit, Some(Some(Bytes(7))));
        assert_eq!(p.files_limit, Some(Some(3)));
        for text in ["{}", r#"{"space_limit":null}"#, r#"{"files_limit":3}"#] {
            assert_eq!(serde_json::to_string(&patch(text).unwrap()).unwrap(), text);
        }
        for bad in [
            r#"{"space": "7"}"#,
            r#"{"space_limit": 7}"#,
            r#"{"space_limit": "+7"}"#,
            r#"{"space_limit": ""}"#,
            r#"{"space_limit": "340282366920938463463374607431768211456"}"#,
            r#"{"files_limit": -1}"#,
            r#"{"files_limit": "3"}"#,
        ] {
            assert!(patch(bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn bytes_keep_every_digit() {
        let text = format!("\"{}\"", u128::MAX);
        let bytes: Bytes = serde_json::from_str(&text).unwrap();
        assert_eq!(bytes, Bytes(u128::MAX));
        assert_eq!(serde_json::to_string(&bytes).unwrap(), text);
    }

    #[test]
    fn a_subject_has_one_spelling() {
        for (text, subject) in [
            ("dataset", Subject::Dataset),
            ("user-0", Subject::User(0)),
            ("group-4294967295", Subject::Group(u32::MAX)),
        ] {
            assert_eq!(text.parse(), Ok(subject));
            assert_eq!(subject.to_string(), text);
        }
        for bad in [
            "",
            "user",
            "user-",
            "user-+1",
            "user-01",
            "user--1",
            "user-4294967296",
            "User-1",
            "dataset-1",
            "dataset ",
        ] {
            assert!(bad.parse::<Subject>().is_err(), "{bad:?}");
        }
    }
}
