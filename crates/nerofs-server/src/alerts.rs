// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Mohamed-DN and NeroFS contributors
// Additional permission under AGPL-3.0 section 7: NeroFS Plugin Exception 1.0 (LICENSE-EXCEPTION.md)

//! What is wrong with the datasets now and needs their owner (ADR-0021, `plan/phase-3/ALERTS.md`).
//!
//! One thread looks at the state every [`TICK`] and keeps the list of open [`Alert`]s. It never waits
//! for a disk: questions about free space, and the file that remembers the list over a restart, are
//! left to threads of their own, one at a time for each. Nothing in the data path waits for this
//! module, and nothing leaves the server from here; `alerts_neronet` sends the list if the owner wants it.

use std::collections::{BTreeMap, HashMap};
use std::fmt;
use std::io::{Read as _, Write as _};
use std::path::{Path, PathBuf};
use std::sync::mpsc::{Receiver, RecvTimeoutError, Sender, TryRecvError, channel};
use std::sync::{Arc, Mutex, PoisonError};
use std::thread::JoinHandle;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use nerofs_api::DiskHealth;
use nerofs_api::backup::{BackupNote, MAX_NOTE_BYTES};
use nerofs_api::disks::{DiskCount, DiskNote};
use nerofs_core::config::Config;
use nerofs_core::id::DatasetId;
use nerofs_core::space::HostRoom;
use nerofs_vfs::FailureCause;
use serde::{Deserialize, Serialize};

use crate::audit::AuditSample;
use crate::datasets::DATASET_ID_FILE;
use crate::key_copies::{KeyCopySample, KeyCopyState};
use crate::limits::LimitsSample;
use crate::maintenance::SNAPSHOT_PATIENCE;
use crate::many_changes::ManyChangesSample;
use crate::metrics::{DatasetSample, HealthSource};
use crate::nfs_stack::NfsStack;
use crate::snapshots::{LOOK_AGAIN, SnapshotSample, SnapshotTrouble};
use crate::store_answers;

/// Time between two looks.
const TICK: Duration = Duration::from_secs(15);
/// A disk that gives no sign of progress for this long is said to hang. A checkpoint on a very slow
/// disk may take a minute.
const HANGS_AFTER: Duration = Duration::from_secs(120);
/// An alert that may come and go must be over for this long before it leaves the list.
const OVER_AFTER: Duration = Duration::from_secs(300);
/// So many errors within one look are no single bad moment.
const MANY_ERRORS: u64 = 10;
/// Without any question to a disk its last error counts for this long. For ever would be wrong: `/readyz`
/// may keep the clients away whose reads would show that it is over.
const UNASKED: Duration = Duration::from_secs(3600);
/// How long a look waits for the disks to say how much is free. One that hangs is not asked again.
const SPACE_WAIT: Duration = Duration::from_millis(100);
/// After this long the list counts as whole, even if a disk has never answered.
const SETTLE: Duration = Duration::from_secs(60);
/// How long the start and the stop of the thread wait for the state file.
const FILE_WAIT: Duration = Duration::from_secs(1);
/// Largest state file that is read.
const MAX_STATE_BYTES: u64 = 256 * 1024;

/// The check of the backups runs twice a day, some hours after the backup, and the age that it allows is
/// meant for that moment.
const BACKUP_MARGIN: i64 = 6 * 3600;
/// Without a new note for this long nobody checks the backups any more.
const NOTE_TOO_OLD: i64 = 48 * 3600;
/// The disks are asked four times a day. After three days without a word nobody knows how they are.
const DISKS_TOO_OLD: i64 = 3 * 86_400;
/// Times of a note may be ahead by this much.
const CLOCK_SLACK: i64 = 300;
/// A machine that was off makes the backup it missed after the start, and may not know the time at once.
/// The backup comes with a drill, which takes hours if there is much to read.
const BACKUP_GRACE: Duration = Duration::from_secs(6 * 3600);
/// So old a backup is worth a word also right after the start: some machines never run for long.
const BACKUP_TOO_OLD: i64 = 7 * 86_400;

/// The snapshot schedule may fail for this long before it is worth a word.
const SNAPSHOTS_STOPPED: Duration = Duration::from_secs(86_400);
/// By the wall clock, which goes on while the machine is off or asleep, only a trouble counts that lasts for this
/// long after the start or the waking up too. Otherwise one bad moment before the night would be one of a day.
const SNAPSHOTS_AGAIN: Duration = Duration::from_secs(2 * 3600);
/// Without a word from the schedule for this long the time begins to count, for example because an upload runs.
pub(crate) const SNAPSHOTS_QUIET: Duration = Duration::from_secs(3600);
/// An upload keeps the schedule waiting for six hours and a half at most, so silence is a trouble only after this.
pub(crate) const SNAPSHOTS_SILENT: Duration = Duration::from_secs(8 * 3600);
const _: () =
    assert!(LOOK_AGAIN.as_secs() + SNAPSHOT_PATIENCE.as_secs() < SNAPSHOTS_SILENT.as_secs());
/// So old a trouble is worth a word also soon after the start: some machines never run for long.
const SNAPSHOTS_LONG_AGO: i64 = 7 * 86_400;
/// How soon. By then the clock is set.
const CLOCK_SET: Duration = Duration::from_secs(300);
/// 2020: an earlier date comes from a clock that is not set.
const NO_DATE: i64 = 1_577_836_800;

/// A machine that was off is given so long after the start for the check that it missed. A check that is late by
/// [`CHECK_TOO_OLD`] is worth a word at once: some machines never run for long.
const CHECK_GRACE: Duration = Duration::from_secs(86_400);
const CHECK_TOO_OLD: i64 = 30 * 86_400;
/// For how long a repair is worth a notice.
const REPAIRED_IS_NEWS: i64 = 30 * 86_400;
/// So long the S3 store must have failed.
const STORE_GONE: Duration = Duration::from_secs(3600);

/// How often the limits are read: they change slowly, and that can wait for the disk.
const LIMITS_EVERY: Duration = Duration::from_secs(300);

/// How many codes there are.
const CODES: usize = 27;

const GIB: u64 = 1 << 30;

/// How much an alert matters.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum Severity {
    /// Good to know. Whoever delivers it must not ring for it.
    Notice,
    /// Becomes urgent if nobody acts.
    Warning,
    /// Files cannot be written or may be lost.
    Urgent,
}

impl Severity {
    /// The stable name.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Notice => "notice",
            Self::Warning => "warning",
            Self::Urgent => "urgent",
        }
    }
}

/// What is wrong. The name of a code ([`AlertCode::as_str`]) never gets another meaning.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum AlertCode {
    /// The dataset did not open at the start.
    DatasetClosed,
    /// The journal, the data or the metadata failed; reads may go on.
    DatasetReadOnly,
    /// The dataset can only be changed by a newer server.
    DatasetNewerFormat,
    /// Nothing new can be created: there are data files that the metadata does not know.
    NewFilesRefused,
    /// A disk does not answer, or only after minutes.
    DiskHangs,
    /// A disk keeps answering with an error.
    DiskErrors,
    /// Almost no space is left.
    DiskFull,
    /// Little space is left.
    DiskLow,
    /// No recent backup is known to work.
    BackupLate,
    /// The newest backup lacks the dataset.
    BackupIncomplete,
    /// Nobody checks the backups for the server.
    BackupUnknown,
    /// Snapshots are no longer taken by schedule, or old ones no longer removed.
    SnapshotsStopped,
    /// There is no copy of the keys that is sure to open.
    KeyCopyFailed,
    /// Nothing is recorded of who changes what.
    AuditBroken,
    /// The same, where nothing may change without its record.
    AuditStopsChanges,
    /// A part of the record is damaged.
    AuditDamaged,
    /// The record does not reach back as far as asked for.
    AuditShort,
    /// So much was deleted today that the record only counts it.
    AuditCrowded,
    /// A disk says that it expects to fail, or counts new errors.
    DiskWorn,
    /// The check of the stored data found damage that is not repaired.
    DamageFound,
    /// So much was damaged at once that the server repairs nothing more by itself.
    RepairStopped,
    /// The stored data has not been checked completely for too long.
    CheckLate,
    /// Something was damaged and is repaired.
    DamageRepaired,
    /// The S3 store does not answer, or refuses.
    StoreUnreachable,
    /// One user deleted or rewrote many old files at once, and nobody has said that it was meant.
    ManyChanges,
    /// Somebody has used most of what they may.
    LimitNear,
    /// The default limits do not hold for everybody.
    LimitGap,
}

impl AlertCode {
    /// The stable name.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::DatasetClosed => "dataset-closed",
            Self::DatasetReadOnly => "dataset-read-only",
            Self::DatasetNewerFormat => "dataset-newer-format",
            Self::NewFilesRefused => "new-files-refused",
            Self::DiskHangs => "disk-hangs",
            Self::DiskErrors => "disk-errors",
            Self::DiskFull => "disk-full",
            Self::DiskLow => "disk-low",
            Self::BackupLate => "backup-late",
            Self::BackupIncomplete => "backup-incomplete",
            Self::BackupUnknown => "backup-unknown",
            Self::SnapshotsStopped => "snapshots-stopped",
            Self::KeyCopyFailed => "key-copy-failed",
            Self::AuditBroken => "audit-broken",
            Self::AuditStopsChanges => "audit-stops-changes",
            Self::AuditDamaged => "audit-damaged",
            Self::AuditShort => "audit-short",
            Self::AuditCrowded => "audit-crowded",
            Self::DiskWorn => "disk-worn",
            Self::DamageFound => "damage-found",
            Self::RepairStopped => "repair-stopped",
            Self::CheckLate => "check-late",
            Self::DamageRepaired => "damage-repaired",
            Self::StoreUnreachable => "store-unreachable",
            Self::ManyChanges => "many-changes",
            Self::LimitNear => "limit-near",
            Self::LimitGap => "limit-gap",
        }
    }

    /// How much it matters.
    #[must_use]
    pub const fn severity(self) -> Severity {
        match self {
            Self::DiskLow
            | Self::BackupLate
            | Self::BackupIncomplete
            | Self::SnapshotsStopped
            | Self::KeyCopyFailed
            | Self::DiskWorn
            | Self::CheckLate
            | Self::StoreUnreachable
            | Self::AuditBroken
            | Self::AuditDamaged
            | Self::LimitGap
            | Self::AuditCrowded => Severity::Warning,
            Self::BackupUnknown | Self::AuditShort | Self::DamageRepaired | Self::LimitNear => {
                Severity::Notice
            }
            _ => Severity::Urgent,
        }
    }

    /// What it means and what to do, each as sentences for a person.
    #[must_use]
    pub const fn explain(self) -> (&'static str, &'static str) {
        match self {
            Self::DatasetClosed => (
                "it did not open when the server started, and is not served",
                "Change nothing in its directories yet. Read docs/OPERATIONS.md, section 5.6",
            ),
            Self::DatasetReadOnly => (
                "a disk or a check failed, so changes are refused",
                "Read the server's log (journalctl -u nerofs), repair the cause, then run: \
                 sudo systemctl restart nerofs",
            ),
            Self::DatasetNewerFormat => (
                "a newer NeroFS wrote it; this version can only read it",
                "Install the newer version again and restart the server.",
            ),
            Self::NewFilesRefused => (
                "nothing new can be created: the data directory holds files that the metadata does not know",
                "Copy what is new in it to another computer, through the share. Until then do not restart the \
                 server and do not run nerofs-backup, which restarts it; if it runs by itself, first: \
                 sudo systemctl disable --now nerofs-backup.timer. Then read docs/OPERATIONS.md, section 5.6",
            ),
            Self::DiskHangs => (
                "one of its disks does not answer, or only after minutes",
                "Look at the disk and its cables (dmesg shows errors), and check that you have a backup.",
            ),
            Self::DiskErrors => (
                "one of its disks keeps answering with errors, so some files cannot be read",
                "Check that you have a backup, then look at the disk and its cables (dmesg, smartctl). After \
                 the repair open a file on the share: the alert ends about 5 minutes later, or after an hour if the \
                 check of the stored data found it.",
            ),
            Self::DiskFull => (
                "one of its disks is full, or has no room for more files",
                "Delete what you no longer need through the share, or free space or enlarge the disks of \
                 journal_dir, metadata_dir and data_dir (df shows which one is full). Never delete anything \
                 inside these directories by hand.",
            ),
            Self::DiskLow => (
                "one of its disks is nearly full",
                "df shows which one it is: that of journal_dir, metadata_dir or data_dir. Delete what you no \
                 longer need through the share, or plan a larger disk. Never delete anything inside these \
                 directories by hand.",
            ),
            Self::BackupLate => (
                "it has no recent backup that is known to work, or the backups are no longer checked",
                "Keep the newest backup that passed its drill and holds this dataset, also when you need room. \
                 See whether the backup disk is connected and has room, and read why: \
                 journalctl -u nerofs-backup -u nerofs-backup-check. After the repair run: \
                 sudo systemctl start nerofs-backup (the share is unavailable during the copy)",
            ),
            Self::BackupIncomplete => (
                "the newest backup could not save it",
                "Keep the older backups, which hold it. This says why it was left out: \
                 journalctl -u nerofs-backup. An encrypted dataset needs a place for the copy of its keys: \
                 docs/OPERATIONS.md, section 6.2",
            ),
            Self::BackupUnknown => (
                "the server knows of no backup of it",
                "Turn on the backup of every night: docs/OPERATIONS.md, section 6. An encrypted dataset needs a \
                 place for the copy of its keys too: section 6.2. If you save this dataset in \
                 another way, there is nothing to do.",
            ),
            // The cause is known only after a run: `SnapshotTrouble::explain`.
            Self::SnapshotsStopped => (
                "its snapshots by schedule do not work: none is taken, or no old one removed",
                "The server's log may say why: journalctl -u nerofs",
            ),
            // The reason is in `KeyCopySample`.
            Self::KeyCopyFailed => (
                "there is no good copy of its keys",
                "Without it no new backup of this dataset is made, and what you erase stays readable to whoever has the \
                 old copy and the root key. If the disk of copy_dir is away or full, see to that first. The server tries \
                 again by itself, within a day at the latest, or at once after: sudo systemctl restart nerofs. More: \
                 docs/OPERATIONS.md, section 6.2",
            ),
            Self::DiskWorn => (
                "one of its disks says that it may fail soon",
                "Everything still works. Check that you have a backup that passed its drill, and plan a new disk. This says \
                 which disk it is and why: sudo nerofs-disks",
            ),
            Self::DamageFound => (
                "a part of its stored data is damaged on the disk",
                "Do not delete older backups or snapshots now: they may hold the last good copy. This says what is damaged: \
                 sudo nerofs scrub status. Then look at the disk and its cables (dmesg, smartctl), and read \
                 docs/OPERATIONS.md, section 5.10",
            ),
            Self::RepairStopped => (
                "so much of its stored data was damaged at once that nothing more is repaired by itself",
                "This points at the disk, its cable, the controller or the memory, not at single files. Check that you have a \
                 backup that passed its drill, keep the older ones, and find the cause first (dmesg, smartctl). What is \
                 damaged: sudo nerofs scrub status",
            ),
            Self::CheckLate => (
                "its stored data has not been checked completely for more than twice the time it should take",
                "Damage would go unnoticed. The check needs the server to run for some hours or days. This says how far it \
                 is: sudo nerofs scrub status. If the machine is often off, start it when it stays on: \
                 sudo nerofs scrub start",
            ),
            Self::DamageRepaired => (
                "something in its stored data was damaged, and the server repaired it",
                "Nothing is lost. If it comes back, look at the disk (smartctl). This notice goes away after 30 days.",
            ),
            Self::StoreUnreachable => (
                "its S3 store has not answered for an hour, or refuses what the server asks for",
                "The files here are served as usual, but what is new is not copied to S3, and a file whose data is only there \
                 cannot be read. Check the internet connection, the store and its access keys. The reason: \
                 journalctl -u nerofs. The server tries again by itself.",
            ),
            // The numbers and the snapshot are in `ManyChangesSample`.
            Self::ManyChanges => (
                "one user deleted or rewrote many of its older files at once",
                "If nobody means to, stop that device or its share first. sudo nerofs status says more once the dataset is \
                 open; docs/OPERATIONS.md, section 5.19, says how to bring files back",
            ),
            // Who it is stands in `LimitsSample`.
            Self::LimitNear => (
                "somebody has used most of what they may",
                "Everything still works; at the limit they can save nothing more. Who uses what: sudo nerofs quota list, or for \
                 spaces: sudo nerofs space list",
            ),
            Self::LimitGap => (
                "the limits of [dataset.default_limits] do not hold for everybody",
                "sudo nerofs status says for whom once the dataset is open; docs/CONFIGURATION.md says why",
            ),
            // The reason is in `AuditSample`.
            Self::AuditBroken => (
                "the record of who changes what cannot be written; files are served as usual",
                "What cannot be kept for later is only counted. Look at the disk of the server's own directory \
                 (/var/lib/nerofs) and its free space (df). The server tries again by itself.",
            ),
            Self::AuditStopsChanges => (
                "the record of who changes what cannot be written, so changes wait, as strict = true asks for",
                "Look at the disk of the server's own directory (/var/lib/nerofs) and its free space (df). The server \
                 tries again by itself. To let people work without the record: strict = false in the table [audit] of the \
                 server's configuration, then: sudo systemctl restart nerofs",
            ),
            Self::AuditDamaged => (
                "a part of the record of who changed what is damaged",
                "The files themselves are not touched by this, and recording goes on. A disk that is failing, or somebody \
                 who changed the record, can be the cause. What is missing: sudo nerofs audit verify",
            ),
            Self::AuditShort => (
                "the record of who changed what does not reach back as many days as it should",
                "It is full. Raise max_size_mib in the table [audit] of the server's configuration, or ask for fewer days \
                 with keep_days, then: sudo systemctl restart nerofs",
            ),
            Self::AuditCrowded => (
                "so many files were deleted or replaced today that the record only counts some of them",
                "See who does it: sudo nerofs audit list. If nobody means to, stop that device or its share: earlier versions \
                 are in the snapshots, if the dataset has them. The alert ends with the day (UTC).",
            ),
        }
    }

    /// Whether it can come and go by itself.
    const fn flutters(self) -> bool {
        matches!(
            self,
            Self::DiskHangs
                | Self::DiskErrors
                | Self::DiskFull
                | Self::DiskLow
                | Self::AuditBroken
                | Self::AuditStopsChanges
        )
    }
}

/// Something that is wrong now.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Alert {
    /// What it is.
    pub code: AlertCode,
    /// The configured name of the dataset. It must not leave the server.
    pub dataset: Arc<str>,
    /// The id of the dataset, if it could be read.
    pub dataset_id: Option<DatasetId>,
    /// When it began, in seconds since 1970, by the clock of that moment.
    pub since: i64,
}

/// What one look says about one code, from good to bad.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
enum Sign {
    /// It is not so.
    Off,
    /// Not bad enough to begin, not good enough to end; or unknown.
    Between,
    /// It is so.
    On,
}

/// Space of a file system that the server's account can use.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Space {
    /// In bytes.
    free: u64,
    total: u64,
    /// Places for files; 0 in all if the file system has no fixed number.
    free_files: u64,
    total_files: u64,
}

/// Bad below `begin`, good above `end`.
const fn between(free: u64, begin: u64, end: u64) -> Sign {
    if free < begin {
        Sign::On
    } else if free > end {
        Sign::Off
    } else {
        Sign::Between
    }
}

impl Space {
    /// `begin` and `end` are a percentage of the disk and a size; the smaller of the two counts, so that a
    /// large disk does not complain with a terabyte free, nor a small one all the time.
    fn limit(self, percent: u64, bytes: u64) -> u64 {
        (self.total / 100 * percent).min(bytes)
    }

    /// Also when the server is about to refuse writes, which on a small disk is earlier than 2 %, and
    /// when there are places for hardly any more files.
    fn full(self) -> Sign {
        let kept = HostRoom {
            total_bytes: self.total,
            avail_bytes: self.free,
            block_bytes: 0,
            total_files: self.total_files,
            avail_files: self.free_files,
            device: 0,
        };
        let (bytes, slots) = (kept.reserve_bytes(), kept.reserve_files());
        let begin = self.limit(2, GIB).max(bytes / 4 * 5);
        let end = self.limit(3, GIB + GIB / 2).max(bytes / 2 * 3);
        let files = if self.total_files == 0 {
            Sign::Off
        } else {
            between(
                self.free_files,
                (self.total_files / 100).max(slots * 5 / 4),
                (self.total_files / 50).max(slots * 3 / 2),
            )
        };
        between(self.free, begin, end).max(files)
    }

    fn low(self) -> Sign {
        between(
            self.free,
            self.limit(10, 20 * GIB),
            self.limit(12, 24 * GIB),
        )
    }
}

/// What is known about the free space of one directory.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum SpaceAnswer {
    /// No answer yet, for this long.
    Waiting(Duration),
    /// The disk cannot say.
    Unknown,
    Known(Space),
}

/// Everything one look sees of a dataset.
struct Seen<'a> {
    /// `false` if it did not open at the start.
    opened: bool,
    /// `None` for one that is closed.
    health: Option<&'a DatasetSample>,
    /// For how long some work on a disk has made no progress.
    stuck: Duration,
    /// Whether a disk keeps answering with errors.
    errors: Sign,
    space: &'a [SpaceAnswer],
    backup: [(AlertCode, Sign); 3],
    snapshots: Sign,
    worn: Sign,
    /// `None` while they are not known.
    limits: Option<&'a LimitsSample>,
    /// How long the server runs, or since the machine was last asleep or its clock was set forward.
    up: Duration,
    /// Seconds since 1970.
    wall: i64,
}

/// What the file of `nerofs-disks` says.
#[derive(Debug, Clone, PartialEq, Eq)]
enum Disks {
    /// The disk has not given the file yet.
    NotYet,
    /// There is no file, or the server was not told where it is.
    NoNote,
    /// The file cannot be read or is not a note.
    BadNote,
    Note(DiskNote),
}

impl Disks {
    /// The disks of `dataset`, if somebody asked them lately.
    fn of(&self, dataset: &str, wall: i64) -> Option<(u64, DiskCount)> {
        let Self::Note(note) = self else { return None };
        let checked = i64::try_from(note.checked).unwrap_or(i64::MAX);
        let is_fresh = checked <= wall.saturating_add(CLOCK_SLACK)
            && wall.saturating_sub(checked) <= DISKS_TOO_OLD;
        let count = note.datasets.get(dataset).filter(|_| is_fresh)?;
        Some((note.checked, *count))
    }

    /// A disk that nobody asks any more keeps the alert it has: it has not become better.
    fn judge(&self, dataset: &str, wall: i64) -> Sign {
        match (self, self.of(dataset, wall)) {
            (Self::NoNote, _) => Sign::Off,
            (_, None) => Sign::Between,
            (_, Some((_, count))) if count.warns > 0 => Sign::On,
            // The silent one may be the one that warned.
            (_, Some((_, count))) if count.unknown > 0 => Sign::Between,
            _ => Sign::Off,
        }
    }
}

fn read_disks(path: &Path) -> Disks {
    let max = u64::try_from(nerofs_api::disks::MAX_NOTE_BYTES).unwrap_or(u64::MAX);
    match read_small(path, max.saturating_add(1)) {
        Ok(bytes) => DiskNote::parse(&bytes).map_or(Disks::BadNote, Disks::Note),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Disks::NoNote,
        Err(_) => Disks::BadNote,
    }
}

/// What the file of the backup tool says.
#[derive(Debug, Clone, PartialEq, Eq)]
enum Backups {
    /// The server was not told where the file is.
    NotAsked,
    /// The disk has not given the file yet.
    NotYet,
    /// There is no file.
    NoNote,
    /// The file cannot be read or is not a note.
    BadNote,
    Note(BackupNote),
}

impl Backups {
    /// The rules for the backups of `dataset`, which was made at `created`. `up` is how long the
    /// server runs, or since the machine was last asleep.
    fn judge(
        &self,
        dataset: &str,
        created: Option<i64>,
        up: Duration,
        wall: i64,
    ) -> [(AlertCode, Sign); 3] {
        let [late, incomplete, unknown] = match self {
            Self::NotAsked => [Sign::Off; 3],
            Self::NotYet => [Sign::Between; 3],
            Self::NoNote => [Sign::Off, Sign::Off, Sign::On],
            Self::BadNote => [Sign::On, Sign::Between, Sign::Off],
            Self::Note(note) => {
                let time = |t: u64| i64::try_from(t).unwrap_or(i64::MAX);
                let checked = time(note.checked);
                let proven = note.datasets.get(dataset).map_or(0, |d| time(d.proven));
                let ahead = |t: i64| t > wall.saturating_add(CLOCK_SLACK);
                // A new dataset has its first backup in the next night.
                let from = proven.max(created.filter(|t| !ahead(*t)).unwrap_or(0));
                let age = wall.saturating_sub(from);
                let late = ahead(checked)
                    || ahead(proven)
                    || wall.saturating_sub(checked) > NOTE_TOO_OLD
                    || age > time(note.max_age).saturating_add(BACKUP_MARGIN);
                let late = match late {
                    false => Sign::Off,
                    true if up < BACKUP_GRACE && age < BACKUP_TOO_OLD => Sign::Between,
                    true => Sign::On,
                };
                let incomplete = match &note.left_out {
                    None => Sign::Between,
                    Some(names) if names.contains(dataset) => Sign::On,
                    Some(_) => Sign::Off,
                };
                [late, incomplete, Sign::Off]
            }
        };
        [
            (AlertCode::BackupLate, late),
            (AlertCode::BackupIncomplete, incomplete),
            (AlertCode::BackupUnknown, unknown),
        ]
    }
}

/// Reads the file of the backup tool.
fn read_note(path: &Path) -> Backups {
    let max = u64::try_from(MAX_NOTE_BYTES).unwrap_or(u64::MAX);
    match read_small(path, max.saturating_add(1)) {
        Ok(bytes) => BackupNote::parse(&bytes).map_or(Backups::BadNote, Backups::Note),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Backups::NoNote,
        Err(_) => Backups::BadNote,
    }
}

/// A file in which another program says what it found.
#[derive(Debug)]
struct NoteFile<T> {
    path: PathBuf,
    question: Aside<T>,
}

impl<T: Send + 'static> NoteFile<T> {
    fn new(path: PathBuf) -> Self {
        Self {
            path,
            question: Aside::new(),
        }
    }

    /// Asks again, and gives the answer to the question before if it came late.
    fn ask(&mut self, now: Duration, read: fn(&Path) -> T) -> Option<T> {
        let late = self.question.take();
        let path = self.path.clone();
        self.question.start(now, move || read(&path));
        late
    }
}

/// The rules: what `seen` says about every code.
fn judge(seen: &Seen<'_>) -> [(AlertCode, Sign); CODES] {
    let is = |yes: bool| if yes { Sign::On } else { Sign::Off };
    // The worst disk decides. One that cannot say keeps the alert it has.
    let worst = |of: fn(Space) -> Sign| {
        let signs = seen.space.iter().map(|a| match a {
            SpaceAnswer::Known(space) => of(*space),
            SpaceAnswer::Waiting(_) | SpaceAnswer::Unknown => Sign::Between,
        });
        signs.max().unwrap_or(Sign::Between)
    };
    let [mut late, incomplete, unknown] = seen.backup;
    // A backup restarts the server, which such a dataset does not survive: first its own advice.
    if seen.health.is_some_and(|h| h.refuses_new_files) {
        late.1 = Sign::Off;
    }
    let [damage, stopped, check_late, repaired] = judge_check(seen);
    let failures = seen.health.map_or(&[][..], |h| h.failures.as_slice());
    let audit = seen.health.and_then(|h| h.audit.as_ref());
    let unwritten = |strict| is(audit.is_some_and(|a| a.broken.is_some() && a.strict == strict));
    let newer = failures.contains(&FailureCause::ReadOnlyFormat);
    let failed = failures.iter().any(|c| *c != FailureCause::ReadOnlyFormat);
    let silent = seen
        .space
        .iter()
        .any(|a| matches!(a, SpaceAnswer::Waiting(t) if *t >= HANGS_AFTER));
    [
        (AlertCode::DatasetClosed, is(!seen.opened)),
        (AlertCode::DatasetReadOnly, is(failed)),
        (AlertCode::DatasetNewerFormat, is(newer)),
        (
            AlertCode::NewFilesRefused,
            is(seen.health.is_some_and(|h| h.refuses_new_files)),
        ),
        (
            AlertCode::DiskHangs,
            if seen.health.is_none() {
                // A closed dataset does not use its disks.
                Sign::Between
            } else {
                // A failed journal makes no progress either, but that is another alert.
                is(silent || (!failed && seen.stuck >= HANGS_AFTER))
            },
        ),
        (AlertCode::DiskErrors, seen.errors),
        (AlertCode::DiskFull, worst(Space::full)),
        (AlertCode::DiskLow, worst(Space::low)),
        late,
        incomplete,
        unknown,
        (AlertCode::SnapshotsStopped, seen.snapshots),
        (AlertCode::KeyCopyFailed, judge_key_copy(seen.health)),
        (AlertCode::AuditBroken, unwritten(false)),
        (AlertCode::AuditStopsChanges, unwritten(true)),
        (
            AlertCode::AuditDamaged,
            is(audit.is_some_and(|a| a.damaged)),
        ),
        (AlertCode::AuditShort, is(audit.is_some_and(|a| a.short))),
        (
            AlertCode::AuditCrowded,
            is(audit.is_some_and(|a| a.crowded)),
        ),
        (AlertCode::DiskWorn, seen.worn),
        damage,
        stopped,
        check_late,
        repaired,
        (AlertCode::StoreUnreachable, judge_store(seen.health)),
        (
            AlertCode::ManyChanges,
            match seen.health {
                // It waits in the file of the dataset.
                None => Sign::Between,
                Some(h) => is(h
                    .many_changes
                    .as_ref()
                    .is_some_and(ManyChangesSample::is_open)),
            },
        ),
        (
            AlertCode::LimitNear,
            seen.limits.map_or(Sign::Between, |l| {
                match (l.near.is_empty(), l.nearly.is_empty()) {
                    (false, _) => Sign::On,
                    (true, false) => Sign::Between,
                    (true, true) => Sign::Off,
                }
            }),
        ),
        (
            AlertCode::LimitGap,
            seen.limits.map_or(Sign::Between, |l| is(l.has_gap())),
        ),
    ]
}

/// What the check of the stored data says.
fn judge_check(seen: &Seen<'_>) -> [(AlertCode, Sign); 4] {
    use AlertCode::{CheckLate, DamageFound, DamageRepaired, RepairStopped};
    let Some(health) = seen.health.filter(|h| h.failures.is_empty()) else {
        // Nobody checks, and another alert says so.
        return [DamageFound, RepairStopped, CheckLate, DamageRepaired].map(|c| (c, Sign::Between));
    };
    let Some(check) = health.scrub.as_ref().map(|s| &s.health) else {
        return [DamageFound, RepairStopped, CheckLate, DamageRepaired].map(|c| (c, Sign::Off));
    };
    let is = |yes: bool| if yes { Sign::On } else { Sign::Off };
    // Before that the clock may not be set.
    let no_date = seen.up < CLOCK_SET;
    let late_by = check.late_at.map(|at| seen.wall.saturating_sub(at.secs()));
    // A machine that was off for long first gets the time to do what it missed.
    let late = match late_by {
        None => Sign::Off,
        Some(_) if no_date => Sign::Between,
        Some(by) if by >= CHECK_TOO_OLD || by >= 0 && seen.up >= CHECK_GRACE => Sign::On,
        Some(by) if by >= 0 => Sign::Between,
        Some(_) => Sign::Off,
    };
    let repaired = match check.last_repaired {
        None => Sign::Off,
        Some(_) if no_date => Sign::Between,
        Some(at) => {
            let ago = seen.wall.saturating_sub(at.secs());
            is((-CLOCK_SLACK..REPAIRED_IS_NEWS).contains(&ago))
        }
    };
    [
        (
            DamageFound,
            is(check.open_damage > 0 || check.findings_lost),
        ),
        (RepairStopped, is(check.repair_stopped)),
        (CheckLate, late),
        (DamageRepaired, repaired),
    ]
}

/// What the requests to the S3 store say.
fn judge_store(health: Option<&DatasetSample>) -> Sign {
    let Some(health) = health.filter(|h| h.failures.is_empty()) else {
        return Sign::Between;
    };
    match health.store {
        None => Sign::Off,
        Some(s) if s.failing.is_some_and(|d| d >= STORE_GONE) => Sign::On,
        Some(s) if s.failing.is_some() => Sign::Between,
        // After a start nothing is known before the first request.
        Some(s) if !s.asked && s.quiet < store_answers::FORGOTTEN => Sign::Between,
        Some(_) => Sign::Off,
    }
}

/// What the last look at the copy of the keys says.
fn judge_key_copy(health: Option<&DatasetSample>) -> Sign {
    let Some(health) = health.filter(|h| h.failures.is_empty()) else {
        // Nobody looks, and another alert says so.
        return Sign::Between;
    };
    match health.key_copy.as_ref().map(|k| &k.state) {
        Some(KeyCopyState::Failing(_)) => Sign::On,
        Some(KeyCopyState::Waiting) => Sign::Between,
        None | Some(KeyCopyState::NoPlace | KeyCopyState::GivenUp | KeyCopyState::Good) => {
            Sign::Off
        }
    }
}

/// Since when the snapshot schedule has not worked.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Stalled {
    /// By the wall clock.
    since: i64,
    /// It was so in an earlier run of the server, or before the machine slept.
    earlier: bool,
}

/// What the snapshot schedule says. `stalled` outlives the server, so that a machine that runs for some hours a
/// day gets the alert too. `up` is how long the server runs, or since the machine was last asleep or its
/// clock was set forward.
fn judge_snapshots(
    health: Option<&DatasetSample>,
    stalled: &mut Option<Stalled>,
    up: Duration,
    wall: i64,
) -> Sign {
    let Some(health) = health else {
        return Sign::Between;
    };
    let Some(s) = &health.snapshots else {
        *stalled = None;
        return Sign::Off;
    };
    if !health.failures.is_empty() {
        // Nothing runs until the next start, and another alert says so.
        return Sign::Between;
    }
    if s.trouble.is_none() && s.quiet < SNAPSHOTS_QUIET {
        if s.last_success.is_none() {
            return Sign::Between;
        }
        *stalled = None;
        return Sign::Off;
    }
    let stays = s.trouble.is_some_and(SnapshotTrouble::stays);
    if up < CLOCK_SET {
        // What was known is not to be replaced by the date of a clock that is not set yet.
        return if stays { Sign::On } else { Sign::Between };
    }
    let secs = |d: Duration| i64::try_from(d.as_secs()).unwrap_or(i64::MAX);
    let known = stalled.filter(|s| (NO_DATE..=wall).contains(&s.since));
    let Stalled { since, earlier } = *stalled.insert(known.unwrap_or(Stalled {
        since: wall.saturating_sub(secs(s.quiet)),
        earlier: false,
    }));
    let passed = wall.saturating_sub(since);
    // One bad run is no trouble that lasts, however long it had to wait for its turn.
    let lasting = |least: Duration| s.failing.min(up) >= least;
    let on = stays
        || s.quiet >= SNAPSHOTS_STOPPED
        || (passed >= secs(SNAPSHOTS_STOPPED)
            && (lasting(SNAPSHOTS_AGAIN) || s.quiet.min(up) >= SNAPSHOTS_SILENT))
        || (passed >= SNAPSHOTS_LONG_AGO && earlier && lasting(CLOCK_SET));
    if on { Sign::On } else { Sign::Between }
}

/// The open alerts, with what is needed to end them.
#[derive(Debug, Default)]
struct List(BTreeMap<(Arc<str>, AlertCode), Entry>);

#[derive(Debug, Clone, Copy)]
struct Entry {
    since: i64,
    /// Since when it is over, by the monotonic clock.
    over: Option<Duration>,
}

/// What became of an alert.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Change {
    Began,
    Ended,
}

impl List {
    /// Applies `sign`. `now` is a monotonic time, `wall` only becomes the shown beginning.
    fn apply(
        &mut self,
        dataset: &Arc<str>,
        code: AlertCode,
        sign: Sign,
        now: Duration,
        wall: i64,
    ) -> Option<Change> {
        let key = (Arc::clone(dataset), code);
        let Some(entry) = self.0.get_mut(&key) else {
            if sign != Sign::On {
                return None;
            }
            self.0.insert(
                key,
                Entry {
                    since: wall,
                    over: None,
                },
            );
            return Some(Change::Began);
        };
        if sign != Sign::Off {
            entry.over = None;
            return None;
        }
        let over = *entry.over.get_or_insert(now);
        if code.flutters() && now.saturating_sub(over) < OVER_AFTER {
            return None;
        }
        self.0.remove(&key);
        Some(Change::Ended)
    }
}

/// One line of the state file.
#[derive(Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Stored {
    dataset: String,
    code: AlertCode,
    since: i64,
    /// Not an alert yet: it has not lasted long enough.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    waiting: bool,
}

/// The alerts of an earlier run. Anything that is not a list of them counts as none: one message
/// too many is better than a server that does not start.
fn load(path: &Path) -> Vec<Stored> {
    let read = read_small(path, MAX_STATE_BYTES)
        .and_then(|bytes| serde_json::from_slice(&bytes).map_err(std::io::Error::from));
    read.unwrap_or_else(|e| {
        if e.kind() != std::io::ErrorKind::NotFound {
            tracing::warn!(error = %e, "cannot read the earlier alerts; they may be reported again");
        }
        Vec::new()
    })
}

/// The first `most` bytes of a regular file.
pub(crate) fn read_small(path: &Path, most: u64) -> std::io::Result<Vec<u8>> {
    let mut bytes = Vec::new();
    let mut options = std::fs::OpenOptions::new();
    options.read(true);
    #[cfg(target_os = "linux")]
    {
        use rustix::fs::OFlags;
        let flags = OFlags::NOFOLLOW | OFlags::NONBLOCK;
        std::os::unix::fs::OpenOptionsExt::custom_flags(&mut options, flags.bits().cast_signed());
    }
    let file = options.open(path)?;
    if !file.metadata()?.is_file() {
        return Err(std::io::Error::other("not a regular file"));
    }
    file.take(most).read_to_end(&mut bytes)?;
    Ok(bytes)
}

/// Replaces the state file.
pub(crate) fn save(path: &Path, bytes: &[u8]) -> std::io::Result<()> {
    let mut dirs = std::fs::DirBuilder::new();
    dirs.recursive(true);
    let mut options = std::fs::OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        std::os::unix::fs::DirBuilderExt::mode(&mut dirs, 0o700);
        std::os::unix::fs::OpenOptionsExt::mode(&mut options, 0o600);
    }
    if let Some(dir) = path.parent() {
        dirs.create(dir)?;
    }
    // A leftover, or something else in its place, is not written into.
    let new = path.with_extension("new");
    match std::fs::remove_file(&new) {
        Err(e) if e.kind() != std::io::ErrorKind::NotFound => return Err(e),
        _ => {}
    }
    let mut file = options.open(&new)?;
    file.write_all(bytes)?;
    file.sync_all()?;
    std::fs::rename(new, path)
}

/// Seconds since 1970; 0 for anything before.
pub(crate) fn unix_time(t: SystemTime) -> i64 {
    t.duration_since(UNIX_EPOCH)
        .map_or(0, |d| i64::try_from(d.as_secs()).unwrap_or(i64::MAX))
}

#[cfg(target_os = "linux")]
fn space_of(dir: &Path) -> std::io::Result<Option<Space>> {
    let s = rustix::fs::statvfs(dir)?;
    // A file system without a size, as some network ones, says nothing about space.
    Ok((s.f_blocks > 0).then(|| Space {
        free: s.f_bavail.saturating_mul(s.f_frsize),
        total: s.f_blocks.saturating_mul(s.f_frsize),
        free_files: s.f_favail,
        total_files: s.f_files,
    }))
}

#[cfg(not(target_os = "linux"))]
const fn space_of(_: &Path) -> std::io::Result<Option<Space>> {
    Ok(None)
}

/// Work on a disk, in a thread of its own, one piece at a time: a disk that hangs costs one thread
/// and stops nobody.
#[derive(Debug)]
struct Aside<T> {
    running: Option<(Receiver<T>, Duration)>,
}

impl<T: Send + 'static> Default for Aside<T> {
    fn default() -> Self {
        Self::new()
    }
}

impl<T: Send + 'static> Aside<T> {
    const fn new() -> Self {
        Self { running: None }
    }

    /// Starts `work` at `now` unless the last piece still runs. Returns whether it started.
    fn start(&mut self, now: Duration, work: impl FnOnce() -> T + Send + 'static) -> bool {
        if self.running.is_some() {
            return false;
        }
        let (tx, rx) = channel();
        let started = std::thread::Builder::new()
            .name("alerts-disk".to_owned())
            .spawn(move || {
                let _ = tx.send(work());
            });
        if started.is_ok() {
            self.running = Some((rx, now));
        }
        started.is_ok()
    }

    /// The result, once.
    fn take(&mut self) -> Option<T> {
        let (rx, _) = self.running.as_ref()?;
        match rx.try_recv() {
            Ok(result) => {
                self.running = None;
                Some(result)
            }
            Err(TryRecvError::Empty) => None,
            Err(TryRecvError::Disconnected) => {
                self.running = None;
                None
            }
        }
    }

    /// As [`Self::take`], but waits a little.
    fn take_within(&mut self, most: Duration) -> Option<T> {
        let (rx, _) = self.running.as_ref()?;
        let result = rx.recv_timeout(most);
        if !matches!(result, Err(RecvTimeoutError::Timeout)) {
            self.running = None;
        }
        result.ok()
    }

    /// For how long the piece that runs has done so.
    fn waiting(&self, now: Duration) -> Option<Duration> {
        self.running
            .as_ref()
            .map(|(_, since)| now.saturating_sub(*since))
    }
}

/// One directory and what is known about its space.
#[derive(Debug)]
struct Dir {
    path: PathBuf,
    question: Aside<std::io::Result<Option<Space>>>,
    last: Option<Space>,
    /// How many answers were errors, and whether the last one was.
    errors: (u64, bool),
    /// It has said something, whatever it was.
    answered: bool,
}

impl Dir {
    /// Takes a late answer and asks again, unless the disk still owes one.
    fn ask(&mut self, now: Duration) {
        let late = self.question.take();
        self.hear(late);
        if self.question.running.is_none() {
            let path = self.path.clone();
            self.question.start(now, move || space_of(&path));
        }
    }

    /// Waits until `deadline` for an answer to the question that [`Self::ask`] asked just now.
    fn listen(&mut self, now: Duration, deadline: Instant) {
        if self.question.waiting(now) == Some(Duration::ZERO) {
            let most = deadline.saturating_duration_since(Instant::now());
            let answer = self.question.take_within(most);
            self.hear(answer);
        }
    }

    /// A question of this very look does not hide the answer to the one before: a disk that is always a
    /// little late can be full too.
    fn answer(&self, now: Duration) -> SpaceAnswer {
        match (self.question.waiting(now), self.last) {
            (None | Some(Duration::ZERO), Some(space)) => SpaceAnswer::Known(space),
            (None, None) => SpaceAnswer::Unknown,
            (Some(waiting), _) => SpaceAnswer::Waiting(waiting),
        }
    }

    fn hear(&mut self, answer: Option<std::io::Result<Option<Space>>>) {
        if let Some(answer) = answer {
            self.errors = (self.errors.0 + u64::from(answer.is_err()), answer.is_err());
            self.last = answer.ok().flatten();
            self.answered = true;
        }
    }
}

/// Tells errors that repeat from a single one.
#[derive(Debug, Default)]
struct Errors {
    /// All that were seen so far.
    count: u64,
    /// When the last look found new ones.
    last: Option<Duration>,
    /// No good answer has come since then.
    failing: bool,
}

impl Errors {
    /// `count` is the number since the start, `failing` whether no good answer followed
    /// the last of them (or the start).
    fn look(&mut self, count: u64, failing: bool, now: Duration) -> Sign {
        let recent = self
            .last
            .is_some_and(|t| now.saturating_sub(t) < OVER_AFTER);
        let unhealed = self.last.is_some() && self.failing;
        self.failing = failing;
        if count > self.count {
            let many = count - self.count >= MANY_ERRORS;
            self.count = count;
            self.last = Some(now);
            if recent || unhealed || many {
                Sign::On
            } else {
                Sign::Between
            }
        } else if failing && now.saturating_sub(self.last.unwrap_or_default()) < UNASKED {
            // Nobody has asked again, so nothing says that it is over.
            Sign::Between
        } else {
            Sign::Off
        }
    }
}

/// A configured dataset, open or not.
struct Watched {
    name: Arc<str>,
    id: Option<DatasetId>,
    /// `None` if it did not open.
    health: Option<Arc<dyn HealthSource>>,
    dirs: Vec<Dir>,
    /// For each kind of disk work: the piece that runs, and since when it is the same one.
    work: [Option<(u64, Duration)>; 4],
    errors: Errors,
    /// When it was made, by the wall clock; `None` if that cannot be told.
    created: Option<i64>,
    stalled: Option<Stalled>,
    limits: Limits,
}

/// What is known about the limits of a dataset.
#[derive(Default)]
struct Limits {
    question: Aside<nerofs_core::Result<Option<LimitsSample>>>,
    asked: Option<Duration>,
    /// `None` until the first answer, and while it cannot be read.
    last: Option<LimitsSample>,
}

impl Limits {
    fn ask(&mut self, now: Duration, health: &Arc<dyn HealthSource>) {
        if let Some(answer) = self.question.take() {
            self.last = answer.ok().flatten();
        }
        let due = self
            .asked
            .is_none_or(|t| now.saturating_sub(t) >= LIMITS_EVERY);
        let health = Arc::clone(health);
        if due && self.question.start(now, move || health.limits()) {
            self.asked = Some(now);
        }
    }
}

impl Watched {
    fn look(
        &mut self,
        now: Duration,
        up: Duration,
        wall: i64,
        backup: [(AlertCode, Sign); 3],
        worn: Sign,
    ) -> [(AlertCode, Sign); CODES] {
        let health = self.health.as_ref().and_then(|h| h.sample());
        let pieces = health.as_ref().map_or([None; 4], |h| {
            let [applying, changing, appending] = h.disk_work;
            // Records that wait for the journal's disk count as one more piece. The applier syncs them
            // when nobody asks for it, but only after its present work, so that moves this one too.
            let syncing = (h.last_lsn > h.durable_lsn)
                .then(|| h.durable_lsn.wrapping_add(applying.unwrap_or_default()));
            [applying, changing, appending, syncing]
        });
        for (work, piece) in self.work.iter_mut().zip(pieces) {
            *work = piece.map(|p| match *work {
                Some((before, since)) if before == p => (p, since),
                _ => (p, now),
            });
        }
        let begun = self.work.iter().flatten().map(|(_, since)| *since).min();
        let space: Vec<_> = self.dirs.iter().map(|d| d.answer(now)).collect();
        let answers = self.dirs.iter().map(|d| d.errors);
        let (count, failing) = answers
            .chain(health.as_ref().map(|h| h.read_errors))
            .fold((0, false), |(n, f), (count, failing)| {
                (n + count, f || failing)
            });
        // A closed dataset does not use its disks.
        let errors = health
            .as_ref()
            .map_or(Sign::Between, |_| self.errors.look(count, failing, now));
        // The check of the stored data reads what nobody else does, and asks again within an hour.
        let check = health.as_ref().and_then(|h| h.scrub.as_ref());
        let errors = if check.is_some_and(|s| s.health.disk_silent) {
            Sign::On
        } else {
            errors
        };
        let snapshots = judge_snapshots(health.as_ref(), &mut self.stalled, up, wall);
        if let Some(health) = &self.health {
            self.limits.ask(now, health);
        }
        judge(&Seen {
            limits: self.limits.last.as_ref(),
            snapshots,
            errors,
            opened: self.health.is_some(),
            health: health.as_ref(),
            stuck: begun.map_or(Duration::ZERO, |b| now.saturating_sub(b)),
            space: &space,
            backup,
            worn,
            up,
            wall,
        })
    }
}

/// The open alerts, for whoever shows or delivers them.
#[derive(Clone, Default)]
pub struct OpenAlerts(Arc<Mutex<Look>>);

/// The result of the last look.
#[derive(Clone, Default)]
struct Look {
    alerts: Arc<[Alert]>,
    facts: Arc<[Facts]>,
    /// The backups that the last check of them found.
    backups: Option<Arc<nerofs_api::Backups>>,
    /// By the wall clock; 0 before the first look.
    at: i64,
    /// Not everything has been asked yet: what an earlier run knew may be missing.
    early: bool,
}

/// What a look learned about a dataset besides its alerts, for whoever shows it.
#[derive(Debug, Clone)]
pub(crate) struct Facts {
    /// The configured name.
    pub(crate) dataset: Arc<str>,
    /// Size and free bytes where the journal, the metadata and the files are; `None` if the disk has
    /// not said. Empty for a dataset that is closed.
    pub(crate) rooms: Vec<Option<(u64, u64)>>,
    /// Its backup; `None` if nothing is known about backups.
    pub(crate) backup: Option<BackupFacts>,
    /// How many snapshots it has; `None` if it is closed.
    pub(crate) live_snapshots: Option<usize>,
    /// See [`DatasetSample::collects`].
    pub(crate) collects: Option<bool>,
    /// Whether it keeps plain files; `None` if it is closed.
    pub(crate) native: Option<bool>,
    /// Its snapshot schedule, if it is open and has one.
    pub(crate) snapshots: Option<SnapshotSample>,
    /// The copy of its keys, if it is open and has keys that can be copied.
    pub(crate) key_copy: Option<KeyCopySample>,
    pub(crate) audit: Option<AuditSample>,
    /// Whether many old files were changed at once.
    pub(crate) many_changes: Option<ManyChangesSample>,
    /// Who is near a limit, and whether everybody has one.
    pub(crate) limits: Option<LimitsSample>,
    /// What its disks say about themselves, if somebody asked them lately.
    pub(crate) disks: Option<DiskHealth>,
}

/// What the note of the backup tool says about a dataset, in seconds.
#[derive(Debug, Clone, Copy)]
pub(crate) struct BackupFacts {
    pub(crate) checked: u64,
    pub(crate) max_age: u64,
    /// `None` if no backup of it was ever proven.
    pub(crate) proven: Option<u64>,
}

impl fmt::Debug for OpenAlerts {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_list().entries(self.get().iter()).finish()
    }
}

impl OpenAlerts {
    /// What is wrong now, by dataset. Waits for no disk.
    #[must_use]
    pub fn get(&self) -> Arc<[Alert]> {
        self.look().alerts
    }

    /// When the list was last brought up to date, in seconds since 1970; 0 if never. If this stands
    /// still, an empty list means nothing.
    #[must_use]
    pub fn last_look(&self) -> i64 {
        self.look().at
    }

    /// Both of the above, from the same look, for whoever tells others what is over. The time is 0 until
    /// everything was asked once.
    pub(crate) fn look_at(&self) -> (Arc<[Alert]>, i64) {
        let look = self.look();
        (look.alerts, if look.early { 0 } else { look.at })
    }

    fn look(&self) -> Look {
        self.0
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clone()
    }

    /// What the last look learned besides. Waits for no disk.
    pub(crate) fn facts(&self) -> Arc<[Facts]> {
        self.look().facts
    }

    /// The backups that the last check of them found; `None` if nobody checks.
    pub(crate) fn backups(&self) -> Option<Arc<nerofs_api::Backups>> {
        self.look().backups
    }

    #[cfg(test)]
    pub(crate) fn set(&self, alerts: Vec<Alert>, at: i64) {
        self.publish(Look {
            alerts: alerts.into(),
            at,
            ..Look::default()
        });
    }

    fn publish(&self, look: Look) {
        *self.0.lock().unwrap_or_else(PoisonError::into_inner) = look;
    }
}

/// Everything the thread owns.
struct Watcher {
    datasets: Vec<Watched>,
    /// `None` if the server was not told about backups.
    note: Option<NoteFile<Backups>>,
    backups: Backups,
    /// What `backups` lists, for the console.
    listed: Option<Arc<nerofs_api::Backups>>,
    disk_note: Option<NoteFile<Disks>>,
    disks: Disks,
    /// The last look by both clocks, and when the machine started or woke up.
    last: Option<(Duration, i64)>,
    awake: Duration,
    list: List,
    open: OpenAlerts,
    /// Where the list is kept, and the save that runs.
    file: Option<(PathBuf, Aside<std::io::Result<()>>)>,
    /// The list of the earlier run, until it is read. Nothing is saved before.
    earlier: Aside<Vec<Stored>>,
    /// The list has changed since it was last given to a save.
    unsaved: bool,
    save_failed: bool,
}

impl Watcher {
    fn new(datasets: Vec<Watched>, file: Option<PathBuf>, open: OpenAlerts) -> Self {
        let mut earlier = Aside::new();
        if let Some(path) = file.clone() {
            earlier.start(Duration::ZERO, move || load(&path));
        }
        let mut watcher = Self {
            datasets,
            note: None,
            backups: Backups::NotAsked,
            listed: None,
            disk_note: None,
            disks: Disks::NoNote,
            last: None,
            awake: Duration::ZERO,
            list: List::default(),
            open,
            file: file.map(|f| (f, Aside::new())),
            earlier,
            unsaved: false,
            save_failed: false,
        };
        if let Some(stored) = watcher.earlier.take_within(FILE_WAIT) {
            watcher.remember(stored);
        }
        watcher
    }

    /// Also looks at the file at `path`, where the backup tool says what it found.
    fn with_note(mut self, path: Option<PathBuf>) -> Self {
        if let Some(path) = path {
            self.backups = Backups::NotYet;
            self.note = Some(NoteFile::new(path));
        }
        self
    }

    /// Also looks at the file at `path`, where `nerofs-disks` says what it found.
    fn with_disk_note(mut self, path: Option<PathBuf>) -> Self {
        if let Some(path) = path {
            self.disks = Disks::NotYet;
            self.disk_note = Some(NoteFile::new(path));
        }
        self
    }

    /// Adds the alerts of the earlier run; the looks end those that are over.
    fn remember(&mut self, stored: Vec<Stored>) {
        for s in stored {
            // A dataset that is no longer configured cannot be looked at.
            let Some(d) = self.datasets.iter_mut().find(|d| *d.name == *s.dataset) else {
                continue;
            };
            if s.code == AlertCode::SnapshotsStopped {
                d.stalled = Some(Stalled {
                    since: s.since,
                    earlier: true,
                });
            }
            if s.waiting {
                continue;
            }
            let entry = Entry {
                since: s.since,
                over: None,
            };
            let known = self.list.0.entry((Arc::clone(&d.name), s.code));
            known.or_insert(entry).since = s.since;
        }
    }

    /// One look at everything.
    fn tick(&mut self, now: Duration, wall: i64) {
        // The monotonic clock stands still while the machine sleeps, and a clock that was wrong jumps.
        if let Some((then, wall_then)) = self.last.replace((now, wall)) {
            let passed = i64::try_from(now.saturating_sub(then).as_secs()).unwrap_or(i64::MAX);
            if wall.saturating_sub(wall_then) > passed.saturating_add(CLOCK_SLACK) {
                self.awake = now;
                for stalled in self.datasets.iter_mut().filter_map(|d| d.stalled.as_mut()) {
                    stalled.earlier = true;
                }
            }
        }
        if let Some(stored) = self.earlier.take() {
            self.remember(stored);
            self.unsaved = true;
        }
        // All disks are asked at once and given one moment together. Without it a full disk would show one
        // look late.
        for dir in self.datasets.iter_mut().flat_map(|d| &mut d.dirs) {
            dir.ask(now);
        }
        if let Some(backups) = self.note.as_mut().and_then(|n| n.ask(now, read_note)) {
            self.hear(backups);
        }
        let disks = self.disk_note.as_mut();
        if let Some(disks) = disks.and_then(|n| n.ask(now, read_disks)) {
            self.hear_disks(disks);
        }
        let deadline = Instant::now() + SPACE_WAIT;
        for dir in self.datasets.iter_mut().flat_map(|d| &mut d.dirs) {
            dir.listen(now, deadline);
        }
        let most = deadline.saturating_duration_since(Instant::now());
        let answer = self
            .note
            .as_mut()
            .and_then(|n| n.question.take_within(most));
        if let Some(backups) = answer {
            self.hear(backups);
        }
        let most = deadline.saturating_duration_since(Instant::now());
        let disks = self.disk_note.as_mut();
        if let Some(disks) = disks.and_then(|n| n.question.take_within(most)) {
            self.hear_disks(disks);
        }
        let up = now.saturating_sub(self.awake);
        for d in &mut self.datasets {
            let backup = self.backups.judge(&d.name, d.created, up, wall);
            let stalled = d.stalled;
            let worn = self.disks.judge(&d.name, wall);
            let signs = d.look(now, up, wall, backup, worn);
            self.unsaved |= d.stalled != stalled;
            let first_change = signs
                .contains(&(AlertCode::ManyChanges, Sign::On))
                .then(|| d.health.as_ref()?.sample()?.many_changes?.incident)
                .flatten()
                .map(|i| i.since);
            for (code, sign) in signs {
                let began = match code {
                    AlertCode::SnapshotsStopped => d.stalled.map_or(wall, |s| s.since),
                    AlertCode::ManyChanges => first_change.unwrap_or(wall),
                    _ => wall,
                };
                match self.list.apply(&d.name, code, sign, now, began) {
                    None => continue,
                    Some(Change::Began) => {
                        tracing::warn!(dataset = %d.name, code = code.as_str(), "alert");
                    }
                    Some(Change::Ended) => {
                        tracing::info!(dataset = %d.name, code = code.as_str(), "alert is over");
                    }
                }
                self.unsaved = true;
            }
        }
        self.publish(now, wall);
        self.save(now);
    }

    fn hear(&mut self, backups: Backups) {
        if backups == Backups::BadNote && self.backups != backups {
            tracing::warn!("the file with the state of the backups cannot be read or understood");
        }
        if self.backups != backups {
            let known: Vec<&str> = self.datasets.iter().map(|d| &*d.name).collect();
            self.listed = match &backups {
                Backups::Note(note) => note.listed(&known).map(Arc::new),
                _ => None,
            };
        }
        self.backups = backups;
    }

    fn hear_disks(&mut self, disks: Disks) {
        if disks == Disks::BadNote && self.disks != disks {
            tracing::warn!("the file with what the disks say cannot be read or understood");
        }
        self.disks = disks;
    }

    /// Whether something was not asked yet. A disk that does not answer is waited for only so long.
    fn early(&self, now: Duration) -> bool {
        let mut dirs = self.datasets.iter().flat_map(|d| &d.dirs);
        now < SETTLE
            && (self.earlier.running.is_some()
                || self.backups == Backups::NotYet
                || self.disks == Disks::NotYet
                || dirs.any(|d| !d.answered))
    }

    fn publish(&self, now: Duration, wall: i64) {
        let ids: HashMap<_, _> = self.datasets.iter().map(|d| (&d.name, d.id)).collect();
        let full = |dataset: &Arc<str>| {
            let key = (Arc::clone(dataset), AlertCode::DiskFull);
            self.list.0.contains_key(&key)
        };
        let alerts = self
            .list
            .0
            .iter()
            // "Full" says it already.
            .filter(|((dataset, code), _)| *code != AlertCode::DiskLow || !full(dataset))
            .map(|((dataset, code), entry)| Alert {
                code: *code,
                dataset: Arc::clone(dataset),
                dataset_id: ids.get(dataset).copied().flatten(),
                since: entry.since,
            })
            .collect();
        let facts: Vec<_> = self
            .datasets
            .iter()
            .map(|d| {
                let sample = d.health.as_ref().and_then(|h| h.sample());
                Facts {
                    dataset: Arc::clone(&d.name),
                    rooms: d
                        .dirs
                        .iter()
                        .map(|dir| match dir.answer(now) {
                            SpaceAnswer::Known(s) => Some((s.total, s.free)),
                            SpaceAnswer::Waiting(_) | SpaceAnswer::Unknown => None,
                        })
                        .collect(),
                    backup: match &self.backups {
                        Backups::Note(note) => Some(BackupFacts {
                            checked: note.checked,
                            max_age: note.max_age,
                            proven: note
                                .datasets
                                .get(&*d.name)
                                .map(|b| b.proven)
                                .filter(|t| *t > 0),
                        }),
                        _ => None,
                    },
                    live_snapshots: sample.as_ref().map(|s| s.live_snapshots),
                    collects: sample.as_ref().and_then(|s| s.collects),
                    // Only data in packs is ever collected.
                    native: sample.as_ref().map(|s| s.collects.is_none()),
                    snapshots: sample.as_ref().and_then(|s| s.snapshots.clone()),
                    audit: sample.as_ref().and_then(|s| s.audit.clone()),
                    many_changes: sample.as_ref().and_then(|s| s.many_changes.clone()),
                    limits: d.limits.last.clone(),
                    key_copy: sample.and_then(|s| s.key_copy),
                    disks: self
                        .disks
                        .of(&d.name, wall)
                        .map(|(checked_at, c)| DiskHealth {
                            checked_at,
                            warns: c.warns,
                            quiet: c.quiet,
                            unknown: c.unknown,
                        }),
                }
            })
            .collect();
        self.open.publish(Look {
            alerts,
            facts: facts.into(),
            backups: self.listed.clone(),
            at: wall,
            early: self.early(now),
        });
    }

    fn save(&mut self, now: Duration) {
        let Some((path, saving)) = &mut self.file else {
            return;
        };
        if let Some(result) = saving.take() {
            if let Err(e) = &result {
                self.unsaved = true;
                if !self.save_failed {
                    tracing::warn!(error = %e, "cannot save the alerts; a restart may report them again");
                }
            }
            self.save_failed = result.is_err();
        }
        if !self.unsaved || self.earlier.running.is_some() {
            return;
        }
        let waiting = self.datasets.iter().filter_map(|d| {
            let code = AlertCode::SnapshotsStopped;
            let since = d.stalled?.since;
            let open = self.list.0.contains_key(&(Arc::clone(&d.name), code));
            (!open).then(|| Stored {
                dataset: d.name.to_string(),
                code,
                since,
                waiting: true,
            })
        });
        let stored: Vec<_> = self
            .list
            .0
            .iter()
            .map(|((dataset, code), entry)| Stored {
                dataset: dataset.to_string(),
                code: *code,
                since: entry.since,
                waiting: false,
            })
            .chain(waiting)
            .collect();
        let Ok(bytes) = serde_json::to_vec(&stored) else {
            return;
        };
        let path = path.clone();
        self.unsaved = !saving.start(now, move || save(&path, &bytes));
    }

    /// Gives the last save a moment.
    fn finish(&mut self) {
        if let Some((_, saving)) = &mut self.file {
            let _ = saving.take_within(FILE_WAIT);
        }
        if self.unsaved {
            self.save(Duration::ZERO);
            if let Some((_, saving)) = &mut self.file {
                let _ = saving.take_within(FILE_WAIT);
            }
        }
    }
}

/// Files outside the datasets. Without them the server still looks at the datasets.
#[derive(Debug, Clone, Default)]
pub struct AlertFiles {
    /// A directory of the server. In it the list survives a restart.
    pub state_dir: Option<PathBuf>,
    /// Where `nerofs-backup status --note` says what it found.
    pub backup_note: Option<PathBuf>,
    /// Where `nerofs-disks --save` says what it found.
    pub disk_note: Option<PathBuf>,
}

/// The running thread.
#[derive(Debug)]
pub struct Alerts {
    open: OpenAlerts,
    /// Dropped to stop the thread.
    stop: Option<Sender<()>>,
    thread: Option<JoinHandle<()>>,
}

impl Alerts {
    /// The first directory of systemd's `STATE_DIRECTORY`, which lists several with `:` between them.
    #[must_use]
    pub fn state_dir(value: &std::ffi::OsStr) -> Option<PathBuf> {
        let first = std::env::split_paths(value).next()?;
        first.is_absolute().then_some(first)
    }

    /// Watches every dataset of `config`; `stack` says which of them are open.
    ///
    /// # Errors
    ///
    /// If the thread cannot be started.
    pub fn start(config: &Config, stack: &NfsStack, files: AlertFiles) -> std::io::Result<Self> {
        let datasets = config
            .datasets
            .iter()
            .map(|d| {
                let open = stack.dataset(&d.name);
                let failed = stack.failed().iter().find(|f| f.name == d.name);
                Watched {
                    name: d.name.as_str().into(),
                    id: open
                        .map(crate::OpenDataset::id)
                        .or_else(|| failed.and_then(|f| f.id)),
                    health: open.map(crate::OpenDataset::health),
                    // The space of a closed dataset is that of a mount point whose disk is missing.
                    dirs: open.map_or_else(Vec::new, |_| {
                        [&d.journal_dir, &d.metadata_dir, &d.data_dir]
                            .map(|path| Dir {
                                path: path.clone(),
                                question: Aside::new(),
                                last: None,
                                errors: (0, false),
                                answered: false,
                            })
                            .into()
                    }),
                    work: [None; 4],
                    errors: Errors::default(),
                    created: std::fs::metadata(d.metadata_dir.join(DATASET_ID_FILE))
                        .and_then(|m| m.modified())
                        .ok()
                        .map(unix_time),
                    stalled: None,
                    limits: Limits::default(),
                }
            })
            .collect();
        let file = files.state_dir.map(|d| d.join("state").join("alerts.json"));
        let open = OpenAlerts::default();
        let handle = open.clone();
        let (stop, stopped) = channel();
        let thread = std::thread::Builder::new()
            .name("alerts".to_owned())
            .spawn(move || {
                let mut watcher = Watcher::new(datasets, file, handle)
                    .with_note(files.backup_note)
                    .with_disk_note(files.disk_note);
                let start = Instant::now();
                loop {
                    watcher.tick(start.elapsed(), unix_time(SystemTime::now()));
                    if stopped.recv_timeout(TICK) != Err(RecvTimeoutError::Timeout) {
                        watcher.finish();
                        return;
                    }
                }
            })?;
        Ok(Self {
            open,
            stop: Some(stop),
            thread: Some(thread),
        })
    }

    /// The open alerts; stays valid after the end of the thread, with the last list.
    #[must_use]
    pub fn open(&self) -> OpenAlerts {
        self.open.clone()
    }
}

impl Drop for Alerts {
    /// Ends the thread. It must be gone before the datasets are closed, because a look at the health of one
    /// holds it for a moment. Whatever the disks do, it takes a few seconds at most.
    fn drop(&mut self) {
        self.stop = None;
        if let Some(thread) = self.thread.take()
            && thread.join().is_err()
        {
            tracing::error!("the alert thread panicked");
        }
    }
}

#[cfg(test)]
mod tests {
    use nerofs_core::time::Timestamp;
    use nerofs_vfs::vfs::scrub::{ScrubHealth, ScrubMetrics};

    use super::*;
    use crate::{ScrubSample, StoreSample};

    const S: fn(u64) -> Duration = Duration::from_secs;

    struct Fake(DatasetId, Mutex<Option<DatasetSample>>);

    impl HealthSource for Fake {
        fn id(&self) -> DatasetId {
            self.0
        }

        fn sample(&self) -> Option<DatasetSample> {
            self.1.lock().unwrap().clone()
        }
    }

    fn healthy() -> DatasetSample {
        DatasetSample {
            last_lsn: 7,
            durable_lsn: 7,
            ..DatasetSample::default()
        }
    }

    /// Nobody is near a limit.
    static WELL: LimitsSample = LimitsSample {
        near: Vec::new(),
        nearly: Vec::new(),
        spaces: false,
        not_counting: false,
        shared: Vec::new(),
    };

    fn seen<'a>(health: &'a DatasetSample, space: &'a [SpaceAnswer]) -> Seen<'a> {
        Seen {
            opened: true,
            health: Some(health),
            stuck: Duration::ZERO,
            errors: Sign::Off,
            space,
            backup: Backups::NotAsked.judge("d", None, Duration::ZERO, 0),
            worn: Sign::Off,
            limits: Some(&WELL),
            snapshots: Sign::Off,
            up: S(900_000),
            wall: 0,
        }
    }

    fn on(signs: [(AlertCode, Sign); CODES]) -> Vec<AlertCode> {
        let on = signs.into_iter().filter(|(_, s)| *s == Sign::On);
        on.map(|(c, _)| c).collect()
    }

    fn watched(name: &str) -> (Watched, Arc<Fake>) {
        let id = DatasetId::from_bytes([7; 16]);
        let fake = Arc::new(Fake(id, Mutex::new(Some(healthy()))));
        let watched = Watched {
            name: name.into(),
            id: Some(id),
            health: Some(Arc::clone(&fake) as Arc<dyn HealthSource>),
            dirs: Vec::new(),
            work: [None; 4],
            errors: Errors::default(),
            created: None,
            stalled: None,
            limits: Limits::default(),
        };
        (watched, fake)
    }

    fn codes(open: &OpenAlerts) -> Vec<AlertCode> {
        open.get().iter().map(|a| a.code).collect()
    }

    #[test]
    fn a_record_that_cannot_be_written_is_urgent_only_if_changes_wait_for_it() {
        let at = |audit| {
            let mut health = healthy();
            health.audit = Some(audit);
            on(judge(&seen(&health, &[])))
        };
        let good = AuditSample::default();
        assert_eq!(at(good.clone()), []);
        let broken = AuditSample {
            broken: Some((Timestamp::UNIX_EPOCH, "full".to_owned())),
            ..good.clone()
        };
        let strict = AuditSample {
            strict: true,
            ..broken.clone()
        };
        assert_eq!(at(broken), [AlertCode::AuditBroken]);
        assert_eq!(at(strict), [AlertCode::AuditStopsChanges]);
        assert!(AlertCode::AuditStopsChanges.severity() == Severity::Urgent);
        assert!(AlertCode::AuditBroken.severity() == Severity::Warning);
        let worn = AuditSample {
            damaged: true,
            short: true,
            crowded: true,
            ..good
        };
        assert_eq!(
            at(worn),
            [
                AlertCode::AuditDamaged,
                AlertCode::AuditShort,
                AlertCode::AuditCrowded
            ]
        );
    }

    /// A dataset whose check says `health`, seen `up` seconds after the start.
    fn checked(health: ScrubHealth, up: u64, wall: i64) -> Vec<(AlertCode, Sign)> {
        let sample = DatasetSample {
            scrub: Some(ScrubSample {
                health,
                metrics: ScrubMetrics::default(),
            }),
            ..healthy()
        };
        let signs = judge(&Seen {
            up: S(up),
            wall,
            ..seen(&sample, &[])
        });
        let of_disks = [AlertCode::DiskFull, AlertCode::DiskLow];
        let mut signs = signs.to_vec();
        signs.retain(|(c, s)| *s != Sign::Off && !of_disks.contains(c));
        signs
    }

    #[test]
    fn many_changed_files_are_an_alert_until_somebody_ends_it() {
        use crate::many_changes::{IncidentShown, NoSnapshot};
        let with = |many_changes| DatasetSample {
            many_changes,
            ..healthy()
        };
        let incident = ManyChangesSample {
            incident: Some(IncidentShown {
                since: 123,
                deleted: 200,
                rewritten: 0,
                replaced: 0,
                users: vec![1000],
                others: false,
                snapshots: Vec::new(),
                no_snapshot: Some(NoSnapshot::PlainFiles),
            }),
            ..ManyChangesSample::default()
        };
        let unreadable = ManyChangesSample {
            unreadable: true,
            ..ManyChangesSample::default()
        };
        let many = AlertCode::ManyChanges;
        for (sample, want) in [
            (None, &[][..]),
            (Some(ManyChangesSample::default()), &[]),
            (Some(incident.clone()), &[many]),
            (Some(unreadable), &[many]),
        ] {
            assert_eq!(on(judge(&seen(&with(sample), &[]))), want);
        }
        assert_eq!(many.severity(), Severity::Urgent);
        // A dataset that failed keeps it, and one that is closed ends nothing.
        let failed = DatasetSample {
            failures: vec![FailureCause::Journal],
            ..with(Some(incident.clone()))
        };
        assert!(on(judge(&seen(&failed, &[]))).contains(&many));
        let closed = Seen {
            limits: None,
            opened: false,
            health: None,
            ..seen(&failed, &[])
        };
        assert!(judge(&closed).contains(&(many, Sign::Between)));

        // It began with the first change, not when somebody looked.
        let (d, fake) = watched("d");
        *fake.1.lock().unwrap() = Some(with(Some(incident)));
        let open = OpenAlerts::default();
        let mut w = Watcher::new(vec![d], None, open.clone());
        w.tick(S(0), 900);
        assert_eq!((codes(&open), open.get()[0].since), (vec![many], 123));
        *fake.1.lock().unwrap() = Some(with(Some(ManyChangesSample::default())));
        w.tick(S(15), 915);
        assert_eq!(codes(&open), []);
    }

    #[test]
    fn a_limit_is_near_until_everybody_is_well_below_it() {
        use nerofs_metadata::schema::QuotaSubject::User;
        let (watched, _) = watched("d");
        let open = OpenAlerts::default();
        let mut w = Watcher::new(vec![watched], None, open.clone());
        let near = LimitsSample {
            near: vec![(User(5), 95)],
            ..LimitsSample::default()
        };
        let nearly = LimitsSample {
            nearly: vec![(User(5), 88)],
            ..LimitsSample::default()
        };
        let gap = LimitsSample {
            shared: vec![7],
            ..LimitsSample::default()
        };
        let well = LimitsSample::default();
        let (limit, missing) = (AlertCode::LimitNear, AlertCode::LimitGap);
        // `None`: it could not be read, and ends nothing.
        for (n, (sample, want)) in [
            (None, vec![]),
            (Some(nearly.clone()), vec![]),
            (Some(near), vec![limit]),
            (Some(nearly), vec![limit]),
            (None, vec![limit]),
            (Some(gap), vec![missing]),
            (Some(well), vec![]),
        ]
        .into_iter()
        .enumerate()
        {
            // Not asked again meanwhile.
            let now = S(1 + 15 * n as u64);
            w.datasets[0].limits = Limits {
                asked: Some(now),
                last: sample,
                ..Limits::default()
            };
            w.tick(now, 1000);
            assert_eq!(codes(&open), want, "{n}");
        }
        assert_eq!(limit.severity(), Severity::Notice);
    }

    #[test]
    fn damage_is_an_alert_until_nothing_is_damaged() {
        use AlertCode::{DamageFound, RepairStopped};
        let good = ScrubHealth::default();
        assert_eq!(checked(good, 900_000, 0), []);
        // What could not be judged is no damage.
        assert_eq!(checked(ScrubHealth { unclear: 3, ..good }, 900_000, 0), []);
        for bad in [
            ScrubHealth {
                open_damage: 1,
                ..good
            },
            ScrubHealth {
                findings_lost: true,
                ..good
            },
        ] {
            assert_eq!(checked(bad, 0, 0), [(DamageFound, Sign::On)]);
        }
        let stopped = ScrubHealth {
            repair_stopped: true,
            ..good
        };
        assert_eq!(checked(stopped, 0, 0), [(RepairStopped, Sign::On)]);
        for code in [DamageFound, RepairStopped] {
            assert_eq!(code.severity(), Severity::Urgent);
        }
    }

    #[test]
    fn a_check_that_is_late_gets_a_day_after_the_start() {
        const DAY: i64 = 86_400;
        let now = NO_DATE + 1000 * DAY;
        let at = |late_by: i64, up: u64| {
            let late_at = Timestamp::new(now - late_by, 0);
            assert!(late_at.is_some());
            let health = ScrubHealth {
                late_at,
                ..ScrubHealth::default()
            };
            let signs = checked(health, up, now);
            assert!(signs.iter().all(|(c, _)| *c == AlertCode::CheckLate));
            signs.first().map_or(Sign::Off, |(_, s)| *s)
        };
        assert_eq!(at(-1, 900_000), Sign::Off);
        assert_eq!(at(0, 86_399), Sign::Between);
        assert_eq!(at(0, 86_400), Sign::On);
        assert_eq!(at(30 * DAY, 300), Sign::On);
        // The clock may not be set yet.
        assert_eq!(at(30 * DAY, 299), Sign::Between);
        assert_eq!(at(-1, 299), Sign::Between);
    }

    #[test]
    fn a_repair_is_a_notice_for_a_month() {
        const DAY: i64 = 86_400;
        let now = NO_DATE + 1000 * DAY;
        let at = |ago: i64| {
            let last_repaired = Timestamp::new(now - ago, 0);
            assert!(last_repaired.is_some());
            let health = ScrubHealth {
                last_repaired,
                ..ScrubHealth::default()
            };
            checked(health, 900_000, now)
        };
        let notice = [(AlertCode::DamageRepaired, Sign::On)];
        assert_eq!(at(0), notice);
        assert_eq!(at(30 * DAY - 1), notice);
        assert_eq!(at(30 * DAY), []);
        // A date that a wrong clock wrote would never pass.
        assert_eq!(at(-DAY), []);
        assert_eq!(AlertCode::DamageRepaired.severity(), Severity::Notice);
    }

    #[test]
    fn a_read_only_dataset_keeps_what_its_check_had_found() {
        let failed = DatasetSample {
            failures: vec![FailureCause::Engine],
            ..healthy()
        };
        let signs = judge(&seen(&failed, &[]));
        for code in [
            AlertCode::DamageFound,
            AlertCode::RepairStopped,
            AlertCode::CheckLate,
            AlertCode::DamageRepaired,
            AlertCode::StoreUnreachable,
        ] {
            assert!(signs.contains(&(code, Sign::Between)), "{code:?}");
        }
    }

    #[test]
    fn a_disk_that_the_check_cannot_read_has_errors() {
        let (mut watched, fake) = watched("d");
        let look = |w: &mut Watched, now: u64| {
            let backup = Backups::NotAsked.judge("d", None, Duration::ZERO, 0);
            on(w.look(S(now), S(now), 0, backup, Sign::Off))
        };
        let set = |disk_silent| {
            let health = ScrubHealth {
                disk_silent,
                ..ScrubHealth::default()
            };
            fake.1.lock().unwrap().as_mut().unwrap().scrub = Some(ScrubSample {
                health,
                metrics: ScrubMetrics::default(),
            });
        };
        assert_eq!(look(&mut watched, 0), []);
        set(true);
        assert_eq!(look(&mut watched, 15), [AlertCode::DiskErrors]);
        set(false);
        assert_eq!(look(&mut watched, 30), []);
    }

    #[test]
    fn a_store_that_fails_for_an_hour_is_an_alert() {
        let at = |store| {
            let health = DatasetSample { store, ..healthy() };
            let signs = judge(&seen(&health, &[]));
            let found = signs
                .iter()
                .find(|(c, _)| *c == AlertCode::StoreUnreachable);
            found.unwrap().1
        };
        let store = |failing: Option<u64>, quiet, asked| {
            Some(StoreSample {
                failing: failing.map(S),
                quiet: S(quiet),
                asked,
            })
        };
        assert_eq!(at(None), Sign::Off);
        assert_eq!(at(store(Some(3600), 5, true)), Sign::On);
        assert_eq!(at(store(Some(3599), 5, true)), Sign::Between);
        assert_eq!(at(store(None, 5, true)), Sign::Off);
        // Nothing is known right after a start, and nothing will be if nobody asks.
        assert_eq!(at(store(None, 5, false)), Sign::Between);
        assert_eq!(at(store(None, 86_400, false)), Sign::Off);
    }

    #[test]
    fn a_key_copy_that_fails_is_an_alert_and_having_none_is_not() {
        let at = |state| {
            let mut health = healthy();
            health.key_copy = Some(KeyCopySample {
                state,
                root_key_checked: None,
            });
            on(judge(&seen(&health, &[])))
        };
        let failing = KeyCopyState::Failing("the disk is away".into());
        assert_eq!(at(failing), [AlertCode::KeyCopyFailed]);
        for quiet in [
            KeyCopyState::NoPlace,
            KeyCopyState::GivenUp,
            KeyCopyState::Waiting,
            KeyCopyState::Good,
        ] {
            assert_eq!(at(quiet), []);
        }
    }

    #[test]
    fn every_fault_has_its_own_code() {
        use AlertCode::*;
        assert_eq!(on(judge(&seen(&healthy(), &[]))), []);
        for cause in [
            FailureCause::Journal,
            FailureCause::DataPlane,
            FailureCause::Engine,
            FailureCause::Precondition,
        ] {
            let h = DatasetSample {
                failures: vec![cause],
                ..healthy()
            };
            // Its journal stands still, which is no second alert.
            let s = Seen {
                stuck: S(900),
                ..seen(&h, &[])
            };
            assert_eq!(on(judge(&s)), [DatasetReadOnly]);
        }
        let h = DatasetSample {
            failures: vec![FailureCause::ReadOnlyFormat],
            ..healthy()
        };
        assert_eq!(on(judge(&seen(&h, &[]))), [DatasetNewerFormat]);
        let h = DatasetSample {
            refuses_new_files: true,
            ..healthy()
        };
        assert_eq!(on(judge(&seen(&h, &[]))), [NewFilesRefused]);
        let and_no_backup = Seen {
            backup: Backups::BadNote.judge("d", None, S(900_000), 0),
            worn: Sign::Off,
            ..seen(&h, &[])
        };
        assert_eq!(on(judge(&and_no_backup)), [NewFilesRefused]);
        let closed = Seen {
            limits: None,
            opened: false,
            health: None,
            stuck: Duration::ZERO,
            errors: Sign::Off,
            space: &[],
            backup: Backups::NotAsked.judge("d", None, Duration::ZERO, 0),
            worn: Sign::Off,
            snapshots: Sign::Between,
            up: S(900_000),
            wall: 0,
        };
        assert_eq!(on(judge(&closed)), [DatasetClosed]);
        let h = healthy();
        for (wait, want) in [(119, &[][..]), (120, &[DiskHangs][..])] {
            let stuck = Seen {
                stuck: S(wait),
                ..seen(&h, &[])
            };
            assert_eq!(on(judge(&stuck)), want);
            assert_eq!(on(judge(&seen(&h, &[SpaceAnswer::Waiting(S(wait))]))), want);
        }
    }

    #[test]
    fn space_counts_by_the_smaller_limit_and_the_worst_disk() {
        let signs = |free, total| {
            let s = Space {
                free,
                total,
                free_files: 0,
                total_files: 0,
            };
            (s.low(), s.full())
        };
        let tib = 1024 * GIB;
        assert_eq!(signs(100 * GIB, 100 * tib), (Sign::Off, Sign::Off));
        assert_eq!(signs(19 * GIB, 100 * tib), (Sign::On, Sign::Off));
        assert_eq!(signs(22 * GIB, 100 * tib), (Sign::Between, Sign::Off));
        assert_eq!(signs(GIB - 1, 100 * tib), (Sign::On, Sign::On));
        assert_eq!(signs(5 * GIB, 10 * GIB), (Sign::Off, Sign::Off));
        assert_eq!(signs(0, 10 * GIB), (Sign::On, Sign::On));
        assert_eq!(signs(u64::MAX, u64::MAX), (Sign::Off, Sign::Off));

        // A small disk is full when the server refuses writes, and any disk without places for files.
        let mib = GIB / 1024;
        assert_eq!(signs(70 * mib, GIB).1, Sign::On);
        assert_eq!(signs(90 * mib, GIB).1, Sign::Between);
        assert_eq!(signs(100 * mib, GIB).1, Sign::Off);
        let files = |free_files| {
            Space {
                free: tib,
                total: tib,
                free_files,
                total_files: 1000,
            }
            .full()
        };
        assert_eq!(
            [70, 85, 94].map(files),
            [Sign::On, Sign::Between, Sign::Off]
        );

        let known = |free| {
            SpaceAnswer::Known(Space {
                free,
                total: tib,
                free_files: 0,
                total_files: 0,
            })
        };
        let h = healthy();
        let low = |space: &[SpaceAnswer]| judge(&seen(&h, space))[7].1;
        assert_eq!(low(&[known(tib), known(GIB), known(tib)]), Sign::On);
        // A disk that does not say anything ends no alert and begins none.
        assert_eq!(low(&[known(tib), SpaceAnswer::Unknown]), Sign::Between);
        assert_eq!(low(&[known(tib), known(tib)]), Sign::Off);
    }

    #[test]
    fn a_disk_around_the_limit_gives_one_alert() {
        let mut list = List::default();
        let d: Arc<str> = "d".into();
        let mut apply =
            |sign, at| list.apply(&d, AlertCode::DiskLow, sign, S(at), 1000 + at as i64);
        assert_eq!(apply(Sign::Between, 0), None);
        assert_eq!(apply(Sign::On, 15), Some(Change::Began));
        for n in 0..100 {
            let sign = [Sign::Off, Sign::On, Sign::Off, Sign::Between][n as usize % 4];
            assert_eq!(apply(sign, 30 + 15 * n), None);
        }
        assert_eq!(apply(Sign::Off, 2000), None);
        assert_eq!(apply(Sign::Off, 2299), None);
        assert_eq!(apply(Sign::Off, 2300), Some(Change::Ended));
        assert_eq!(apply(Sign::On, 2315), Some(Change::Began));
        // What only a restart can end is over at once.
        let mut apply = |sign| list.apply(&d, AlertCode::DatasetClosed, sign, S(0), 0);
        assert_eq!(apply(Sign::On), Some(Change::Began));
        assert_eq!(apply(Sign::Off), Some(Change::Ended));
    }

    #[test]
    fn a_disk_hangs_only_without_any_progress() {
        let (d, fake) = watched("d");
        let open = OpenAlerts::default();
        let mut w = Watcher::new(vec![d], None, open.clone());
        let set = |last, durable| {
            let mut h = fake.1.lock().unwrap();
            let h = h.as_mut().unwrap();
            (h.last_lsn, h.durable_lsn) = (last, durable);
        };
        // Busy: always behind, always moving.
        for n in 0..20 {
            set(n + 10, n);
            w.tick(S(15 * n), 0);
            assert_eq!(codes(&open), []);
        }
        for n in 20..30 {
            w.tick(S(15 * n), 77);
        }
        assert_eq!(codes(&open), [AlertCode::DiskHangs]);
        assert_eq!(open.get()[0].since, 77);
        // The applier, a change or an append to the journal does the same piece for minutes.
        for piece in 0..3 {
            let (d, fake) = watched("d");
            let mut w = Watcher::new(vec![d], None, OpenAlerts::default());
            let work = |done| {
                fake.1.lock().unwrap().as_mut().unwrap().disk_work[piece] = done;
            };
            for n in 0..20 {
                work(Some(n));
                w.tick(S(15 * n), 0);
            }
            assert_eq!(codes(&w.open), []);
            for n in 20..30 {
                w.tick(S(15 * n), 0);
            }
            assert_eq!(codes(&w.open), [AlertCode::DiskHangs]);
            work(None);
            w.tick(S(450), 0);
            w.tick(S(750), 0);
            assert_eq!(codes(&w.open), []);
        }
        // While the applier is busy and moving, nobody syncs what no client asked to sync.
        let (d, fake) = watched("d");
        let mut w = Watcher::new(vec![d], None, OpenAlerts::default());
        for n in 0..20 {
            if let Some(h) = fake.1.lock().unwrap().as_mut() {
                (h.last_lsn, h.durable_lsn, h.disk_work[0]) = (9, 5, Some(n));
            }
            w.tick(S(15 * n), 0);
        }
        assert_eq!(codes(&w.open), []);
        // A dataset that is closed for the shutdown is not a new alert.
        *fake.1.lock().unwrap() = None;
        w.tick(S(450), 0);
        assert_eq!(codes(&open), [AlertCode::DiskHangs]);
    }

    #[test]
    fn a_backup_is_late_when_nothing_proves_a_recent_one() {
        use Sign::{Between, Off, On};
        const HOUR: i64 = 3600;
        let now = 1_800_000_000;
        let long = S(100 * 3600);
        let ago = |hours: i64| now - hours * HOUR;
        let note = |checked: i64, proven: i64| {
            let text = format!(
                r#"{{"version":1,"checked":{checked},"max_age":{},"left_out":["x"],"datasets":{{"d":{{"proven":{proven}}}}}}}"#,
                26 * HOUR
            );
            Backups::Note(BackupNote::parse(text.as_bytes()).unwrap())
        };
        let late = |b: &Backups, created, up| b.judge("d", created, up, now)[0].1;
        for (checked, proven, want) in [
            (ago(1), ago(5), Off),
            // The age that the check allows, and the hours until it runs.
            (ago(1), ago(32), Off),
            (ago(1), ago(33), On),
            (ago(1), 0, On),
            // Nobody checks any more.
            (ago(49), ago(5), On),
            // From the future.
            (ago(-1), ago(5), On),
            (ago(1), ago(-1), On),
        ] {
            assert_eq!(
                late(&note(checked, proven), None, long),
                want,
                "{checked} {proven}"
            );
        }
        // Right after the start of the machine the missed backup gets its chance, unless it is very old.
        assert_eq!(late(&note(ago(60), ago(60)), None, S(60)), Between);
        assert_eq!(late(&note(ago(60), ago(200)), None, S(60)), On);
        // A new dataset waits for its first night, and not for ever.
        assert_eq!(late(&note(ago(1), 0), Some(ago(10)), long), Off);
        assert_eq!(late(&note(ago(1), 0), Some(ago(40)), long), On);
        assert_eq!(late(&note(ago(1), 0), Some(ago(-9)), long), On);

        let signs = |b: Backups, name| b.judge(name, None, long, now).map(|(_, sign)| sign);
        assert_eq!(signs(note(ago(1), ago(5)), "x"), [On, On, Off]);
        assert_eq!(signs(Backups::NotAsked, "d"), [Off; 3]);
        assert_eq!(signs(Backups::NotYet, "d"), [Between; 3]);
        assert_eq!(signs(Backups::NoNote, "d"), [Off, Off, On]);
        assert_eq!(signs(Backups::BadNote, "d"), [On, Between, Off]);
    }

    #[test]
    fn the_note_of_the_backup_tool_is_read_at_each_look() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("status.json");
        let (d, _fake) = watched("d");
        let open = OpenAlerts::default();
        let mut w = Watcher::new(vec![d], None, open.clone()).with_note(Some(path.clone()));
        let mut look = |want: &[AlertCode]| {
            let found = (0..200).any(|_| {
                w.tick(S(9000), 1_800_000_000);
                std::thread::sleep(Duration::from_millis(5));
                codes(&w.open) == want
            });
            assert!(found, "{:?} is not {want:?}", codes(&w.open));
        };
        look(&[AlertCode::BackupUnknown]);
        std::fs::write(&path, "{}").unwrap();
        look(&[AlertCode::BackupLate]);
        let good = r#"{"version":1,"checked":1799999999,"max_age":93600,"left_out":[],"datasets":{"d":{"proven":1799990000}}}"#;
        std::fs::write(&path, good).unwrap();
        look(&[]);
        // An older tool lists no backups, a newer one does.
        assert_eq!(open.backups(), None);
        let made = r#"{"made":9,"proven":0,"live":false,"size":5,"datasets":["d","x"],"damaged":0,"damaged_before":0}"#;
        let listed = good.replace("\"version\"", &format!("\"backups\":[{made}],\"version\""));
        std::fs::write(&path, listed.replace("[]", "[\"d\"]")).unwrap();
        look(&[AlertCode::BackupIncomplete]);
        let shown = open.backups().unwrap();
        assert_eq!(shown.made.first().unwrap().datasets, ["d"]);
        std::fs::remove_file(&path).unwrap();
        // Neither a link nor anything else that is not a file.
        #[cfg(target_os = "linux")]
        {
            std::fs::write(dir.path().join("other"), good).unwrap();
            std::os::unix::fs::symlink(dir.path().join("other"), &path).unwrap();
            look(&[AlertCode::BackupLate, AlertCode::BackupIncomplete]);
        }
    }

    #[test]
    fn a_disk_that_warns_is_told_and_silence_ends_nothing() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("status.json");
        let (d, _fake) = watched("d");
        let mut w =
            Watcher::new(vec![d], None, OpenAlerts::default()).with_disk_note(Some(path.clone()));
        let now = 1_800_000_000;
        let mut look = |wall: i64, want: &[AlertCode], seen: Option<[u32; 3]>| {
            let is_so = |w: &Watcher| {
                let disks = w.open.facts()[0].disks;
                codes(&w.open) == want && disks.map(|c| [c.warns, c.quiet, c.unknown]) == seen
            };
            let found = (0..200).any(|_| {
                w.tick(S(9000), wall);
                std::thread::sleep(Duration::from_millis(5));
                is_so(&w)
            });
            assert!(found, "{:?} {:?}", codes(&w.open), w.open.facts());
        };
        let note = |count: [u32; 3]| {
            let [warns, quiet, unknown] = count;
            let text = format!(
                r#"{{"version":1,"checked":{now},"datasets":{{"d":{{"warns":{warns},"quiet":{quiet},"unknown":{unknown}}}}}}}"#
            );
            std::fs::write(&path, text).unwrap();
        };
        look(now, &[], None);
        note([0, 0, 2]);
        look(now, &[], Some([0, 0, 2]));
        note([1, 1, 0]);
        look(now, &[AlertCode::DiskWorn], Some([1, 1, 0]));
        // Nobody asks any more, a clock that was wrong, or a damaged file.
        look(now + DISKS_TOO_OLD + 1, &[AlertCode::DiskWorn], None);
        look(now - 3600, &[AlertCode::DiskWorn], None);
        std::fs::write(&path, "{}").unwrap();
        look(now, &[AlertCode::DiskWorn], None);
        // A disk that warned does not even answer any more.
        note([0, 1, 1]);
        look(now, &[AlertCode::DiskWorn], Some([0, 1, 1]));
        // Replaced.
        note([0, 1, 0]);
        look(now, &[], Some([0, 1, 0]));
    }

    #[test]
    fn a_machine_that_slept_first_makes_the_backup_it_missed() {
        const DAY: i64 = 86_400;
        let (d, _fake) = watched("d");
        let mut w = Watcher::new(vec![d], None, OpenAlerts::default());
        let friday = 1_800_000_000;
        let text = format!(
            r#"{{"version":1,"checked":{friday},"max_age":93600,"left_out":[],"datasets":{{"d":{{"proven":{friday}}}}}}}"#
        );
        w.backups = Backups::Note(BackupNote::parse(text.as_bytes()).unwrap());
        w.tick(S(90_000), friday + 60);
        w.tick(S(90_015), friday + 3 * DAY);
        assert_eq!(codes(&w.open), []);
        w.tick(S(90_015 + 6 * 3600), friday + 3 * DAY + 6 * 3600);
        assert_eq!(codes(&w.open), [AlertCode::BackupLate]);
    }

    #[test]
    fn full_hides_low() {
        let (d, _fake) = watched("d");
        let open = OpenAlerts::default();
        let mut w = Watcher::new(vec![d], None, open.clone());
        let name: Arc<str> = "d".into();
        for code in [AlertCode::DiskLow, AlertCode::DiskFull] {
            w.list.apply(&name, code, Sign::On, S(0), 5);
            w.publish(S(0), 9);
            assert_eq!(codes(&open), [code]);
        }
    }

    /// Runs looks until the save that they started is done.
    fn settle(w: &mut Watcher, now: u64) {
        w.tick(S(now), 500);
        while w.file.as_ref().unwrap().1.running.is_some() || w.unsaved {
            std::thread::sleep(Duration::from_millis(2));
            w.tick(S(now), 500);
        }
    }

    #[test]
    fn a_restart_does_not_begin_the_same_alert_again() {
        let dir = tempfile::tempdir().unwrap();
        let file = dir.path().join("state/alerts.json");
        let run = |fail: bool| {
            let (d, fake) = watched("d");
            if fail {
                fake.1.lock().unwrap().as_mut().unwrap().refuses_new_files = true;
            }
            let open = OpenAlerts::default();
            let w = Watcher::new(vec![d], Some(file.clone()), open.clone());
            (w, open)
        };
        let (mut w, _) = run(true);
        settle(&mut w, 0);
        let text = std::fs::read_to_string(&file).unwrap();
        assert!(
            text.contains("new-files-refused") && text.contains("500"),
            "{text}"
        );
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::metadata(&file).unwrap().permissions().mode();
            assert_eq!(mode & 0o777, 0o600);
        }
        let (mut w, open) = run(true);
        w.tick(S(0), 900);
        assert!(!w.unsaved);
        assert_eq!(open.get()[0].since, 500, "the first beginning stays");
        let (mut w, open) = run(false);
        settle(&mut w, 0);
        assert_eq!(codes(&open), []);
        assert_eq!(std::fs::read_to_string(&file).unwrap(), "[]");
    }

    /// `trouble` and for how long nothing succeeded; `last`: whether anything did since the start.
    fn schedule(trouble: Option<SnapshotTrouble>, quiet: u64, last: bool) -> DatasetSample {
        DatasetSample {
            snapshots: Some(SnapshotSample {
                last_success: last.then_some(1),
                quiet: S(quiet),
                trouble,
                failing: S(if trouble.is_some() { quiet } else { 0 }),
                ..SnapshotSample::default()
            }),
            ..healthy()
        }
    }

    #[test]
    fn a_snapshot_schedule_has_stopped_after_a_day_or_when_the_list_is_full() {
        use Sign::{Between, Off, On};
        use SnapshotTrouble::*;
        const HOUR: u64 = 3600;
        const NOW: i64 = 1_800_000_000;
        let ago = |hours: i64| {
            Some(Stalled {
                since: NOW - hours * 3600,
                earlier: false,
            })
        };
        let before = |hours: i64| ago(hours).map(|s| Stalled { earlier: true, ..s });
        for (trouble, quiet, last, known, sign, then) in [
            // Works, or worked just now.
            (None, 60, true, before(90), Off, None),
            // Nothing is known yet, so what was known stays.
            (None, 60, false, None, Between, None),
            (None, 60, false, before(900), Between, before(900)),
            // It does not come back: an upload of hours, or something that hangs.
            (None, HOUR, true, None, Between, ago(1)),
            (None, 24 * HOUR - 1, true, ago(23), Between, ago(23)),
            (None, 24 * HOUR, true, ago(24), On, ago(24)),
            // It fails.
            (Some(WrongDate), 60, true, None, Between, None),
            (Some(WrongDate), HOUR, true, None, Between, ago(1)),
            (Some(Erasing), 24 * HOUR, true, ago(24), On, ago(24)),
            // It failed before the restart too. The first bad moment after it is not enough.
            (
                Some(NoRoom),
                2 * HOUR - 1,
                false,
                before(30),
                Between,
                before(30),
            ),
            (Some(NoRoom), 2 * HOUR, false, before(30), On, before(30)),
            (
                Some(NoRoom),
                2 * HOUR,
                false,
                before(23),
                Between,
                before(23),
            ),
            (None, 7 * HOUR, false, before(30), Between, before(30)),
            (None, 8 * HOUR, false, before(30), On, before(30)),
            // Never for two hours, but for a week.
            (Some(NoRoom), 299, false, before(200), Between, before(200)),
            (Some(NoRoom), 300, false, before(200), On, before(200)),
            (Some(NoRoom), 300, false, ago(200), Between, ago(200)),
            // The clock was ahead or not set when it began.
            (Some(NoRoom), HOUR, false, ago(-500), Between, ago(1)),
            (Some(NoRoom), 2 * HOUR, false, ago(400_000), Between, ago(2)),
            // That does not pass by itself.
            (Some(Full), 0, false, None, On, None),
            (Some(Full), HOUR, false, None, On, ago(1)),
            (Some(FullPaused), 0, false, None, On, None),
            (Some(FullWrongDate), 0, false, None, On, None),
            (Some(FullForNow), HOUR, true, None, Between, ago(1)),
            // The clock is not set yet.
            (
                Some(WrongDate),
                60,
                false,
                before(-500),
                Between,
                before(-500),
            ),
        ] {
            let mut stalled = known;
            let sample = schedule(trouble, quiet, last);
            let got = judge_snapshots(Some(&sample), &mut stalled, S(quiet), NOW);
            assert_eq!(
                (got, stalled),
                (sign, then),
                "{trouble:?} {quiet} {known:?}"
            );
        }
        let sign = |health: Option<&DatasetSample>| {
            let mut stalled = ago(30);
            let sign = judge_snapshots(health, &mut stalled, S(90 * HOUR), NOW);
            (sign, stalled)
        };
        assert_eq!(sign(None), (Between, ago(30)), "closed");
        assert_eq!(sign(Some(&healthy())), (Off, None), "without a schedule");
        let failed = DatasetSample {
            failures: vec![FailureCause::Journal],
            ..schedule(Some(Full), 90 * HOUR, true)
        };
        assert_eq!(sign(Some(&failed)), (Between, ago(30)));
    }

    #[test]
    fn a_night_asleep_is_no_day_of_trouble() {
        const NOW: i64 = 1_800_000_000;
        for (trouble, again) in [
            (None, SNAPSHOTS_SILENT),
            (Some(SnapshotTrouble::NoRoom), SNAPSHOTS_AGAIN),
        ] {
            let (d, fake) = watched("d");
            let mut w = Watcher::new(vec![d], None, OpenAlerts::default());
            // `up` by the clock that stands still during the sleep.
            let mut look = |up: u64, asleep: i64| {
                *fake.1.lock().unwrap() = Some(schedule(trouble, up, true));
                w.tick(S(up), NOW + i64::try_from(up).unwrap() + asleep);
                codes(&w.open)
            };
            assert_eq!(look(3600, 0), []);
            assert_eq!(look(7200, 0), []);
            let night = 30 * 3600;
            assert_eq!(look(7215, night), [], "{trouble:?}");
            let later = 7215 + again.as_secs();
            assert_eq!(look(later - 1, night), []);
            assert_eq!(look(later, night), [AlertCode::SnapshotsStopped]);
        }
    }

    #[test]
    fn one_bad_run_after_a_long_wait_is_no_day_of_trouble() {
        const NOW: i64 = 1_800_000_000;
        let mut stalled = Some(Stalled {
            since: NOW - 90_000,
            earlier: true,
        });
        let mut sample = schedule(Some(SnapshotTrouble::Erasing), 4 * 3600, true);
        sample.snapshots.as_mut().unwrap().failing = S(60);
        let sign = judge_snapshots(Some(&sample), &mut stalled, S(3 * 3600), NOW);
        assert_eq!(sign, Sign::Between);
    }

    #[test]
    fn a_clock_that_is_set_late_forgets_no_trouble() {
        const NOW: i64 = 1_800_000_000;
        let (mut d, fake) = watched("d");
        let known = Stalled {
            since: NOW - 90_000,
            earlier: true,
        };
        d.stalled = Some(known);
        let mut w = Watcher::new(vec![d], None, OpenAlerts::default());
        let mut look = |up: u64, wall: i64, trouble| {
            *fake.1.lock().unwrap() = Some(schedule(Some(trouble), up, false));
            w.tick(S(up), wall);
            (codes(&w.open), w.datasets[0].stalled)
        };
        assert_eq!(
            look(15, 15, SnapshotTrouble::WrongDate),
            (vec![], Some(known))
        );
        assert_eq!(
            look(30, NOW, SnapshotTrouble::NoRoom),
            (vec![], Some(known))
        );
        let later = look(7230, NOW + 7200, SnapshotTrouble::NoRoom);
        assert_eq!(later, (vec![AlertCode::SnapshotsStopped], Some(known)));
    }

    #[test]
    fn a_schedule_that_fails_in_every_short_run_is_noticed() {
        const DAY: i64 = 86_400;
        let dir = tempfile::tempdir().unwrap();
        let file = dir.path().join("alerts.json");
        // Two hours each day. Returns the alerts at the end.
        let day = |n: i64, sample: &dyn Fn(u64) -> DatasetSample| {
            let (d, fake) = watched("d");
            let mut w = Watcher::new(vec![d], Some(file.clone()), OpenAlerts::default());
            for quarter in 0..=8 {
                let up = quarter * 900;
                *fake.1.lock().unwrap() = Some(sample(up));
                w.tick(S(up), n * DAY + i64::try_from(up).unwrap());
            }
            w.finish();
            w.open.get().to_vec()
        };
        let bad = |up| schedule(Some(SnapshotTrouble::NoRoom), up, false);
        assert_eq!(day(20_000, &bad), []);
        let text = std::fs::read_to_string(&file).unwrap();
        assert!(text.contains("\"waiting\":true"), "{text}");
        let open = day(20_001, &bad);
        assert_eq!(open.len(), 1, "{open:?}");
        assert_eq!(
            (open[0].code, open[0].since),
            (AlertCode::SnapshotsStopped, 20_000 * DAY)
        );
        let text = std::fs::read_to_string(&file).unwrap();
        assert!(!text.contains("waiting"), "{text}");
        assert_eq!(day(20_002, &bad), open, "still the same one");
        assert_eq!(day(20_003, &|_| schedule(None, 0, true)), []);
        assert_eq!(std::fs::read_to_string(&file).unwrap(), "[]");
        assert_eq!(day(20_004, &bad), []);
    }

    #[test]
    fn a_damaged_or_foreign_state_file_is_ignored() {
        let dir = tempfile::tempdir().unwrap();
        let file = dir.path().join("alerts.json");
        let loaded = |content: &[u8]| {
            std::fs::write(&file, content).unwrap();
            let (d, _fake) = watched("d");
            let w = Watcher::new(vec![d], Some(file.clone()), OpenAlerts::default());
            w.list.0.len()
        };
        let line = |d: &str, c: &str| format!(r#"[{{"dataset":"{d}","code":"{c}","since":1}}]"#);
        assert_eq!(loaded(line("d", "disk-low").as_bytes()), 1);
        assert_eq!(loaded(line("other", "disk-low").as_bytes()), 0);
        assert_eq!(loaded(line("d", "unheard-of").as_bytes()), 0);
        assert_eq!(loaded(b""), 0);
        assert_eq!(loaded(b"{}"), 0);
        assert_eq!(loaded(&[0xFF; 100]), 0);
        assert_eq!(loaded(&vec![b'['; 400_000]), 0);
    }

    #[test]
    fn errors_of_a_disk_count_when_they_repeat() {
        let (d, fake) = watched("d");
        let mut w = Watcher::new(vec![d], None, OpenAlerts::default());
        let mut look = |at: u64, errors: (u64, bool)| {
            fake.1.lock().unwrap().as_mut().unwrap().read_errors = errors;
            w.tick(S(at), 0);
            codes(&w.open)
        };
        // One bad moment, and another long after it with good reads between them.
        assert_eq!(look(0, (1, true)), []);
        assert_eq!(look(15, (1, false)), []);
        assert_eq!(look(400, (2, false)), []);
        // Again within minutes.
        assert_eq!(look(500, (9, true)), [AlertCode::DiskErrors]);
        // Nobody reads any more: that does not heal the disk.
        assert_eq!(look(4000, (9, true)), [AlertCode::DiskErrors]);
        assert_eq!(look(4015, (9, false)), [AlertCode::DiskErrors]);
        assert_eq!(look(4315, (9, false)), []);
        // For an hour. Then the next read has to tell.
        look(5000, (10, true));
        assert_eq!(look(5015, (11, true)), [AlertCode::DiskErrors]);
        assert_eq!(look(8600, (11, true)), [AlertCode::DiskErrors]);
        look(8615, (11, true));
        assert_eq!(look(8915, (11, true)), []);
    }

    #[test]
    fn errors_far_apart_count_when_nothing_was_read_between_them_or_they_are_many() {
        for (first, second) in [((1, true), (2, true)), ((1, false), (11, false))] {
            let (d, fake) = watched("d");
            let mut w = Watcher::new(vec![d], None, OpenAlerts::default());
            let mut look = |at: u64, errors: (u64, bool)| {
                fake.1.lock().unwrap().as_mut().unwrap().read_errors = errors;
                w.tick(S(at), 0);
                codes(&w.open)
            };
            // Before the first read nothing is known, which is no error.
            assert_eq!(look(0, (0, true)), []);
            assert_eq!(look(15, first), []);
            assert_eq!(look(30, first), []);
            assert_eq!(look(1000, second), [AlertCode::DiskErrors]);
        }
    }

    #[test]
    fn a_restart_does_not_heal_a_disk() {
        let (d, fake) = watched("d");
        let mut w = Watcher::new(vec![d], None, OpenAlerts::default());
        w.list
            .apply(&"d".into(), AlertCode::DiskErrors, Sign::On, S(0), 5);
        let mut look = |at: u64, errors: (u64, bool)| {
            fake.1.lock().unwrap().as_mut().unwrap().read_errors = errors;
            w.tick(S(at), 0);
            codes(&w.open)
        };
        look(0, (0, true));
        assert_eq!(look(900, (0, true)), [AlertCode::DiskErrors]);
        look(915, (0, false));
        assert_eq!(look(1215, (0, false)), []);
    }

    #[test]
    #[cfg(target_os = "linux")]
    fn a_disk_that_cannot_say_how_much_is_free_gives_errors() {
        let dir = tempfile::tempdir().unwrap();
        let (mut d, _fake) = watched("d");
        d.dirs.push(Dir {
            path: dir.path().join("gone"),
            question: Aside::new(),
            last: None,
            errors: (0, false),
            answered: false,
        });
        let mut w = Watcher::new(vec![d], None, OpenAlerts::default());
        let found = (0..100).any(|n| {
            w.tick(S(n), 0);
            std::thread::sleep(Duration::from_millis(20));
            codes(&w.open) == [AlertCode::DiskErrors]
        });
        assert!(found);
    }

    #[test]
    fn a_disk_that_filled_up_stays_an_alert_when_its_dataset_no_longer_opens() {
        let (mut d, _fake) = watched("d");
        d.health = None;
        let mut w = Watcher::new(vec![d], None, OpenAlerts::default());
        w.list
            .apply(&"d".into(), AlertCode::DiskFull, Sign::On, S(0), 5);
        for n in 0..50 {
            w.tick(S(15 * n), 0);
        }
        assert_eq!(
            codes(&w.open),
            [AlertCode::DatasetClosed, AlertCode::DiskFull]
        );
    }

    #[test]
    fn systemd_may_name_several_directories() {
        let dir = |v: &str| Alerts::state_dir(v.as_ref());
        assert_eq!(dir("/var/lib/a"), Some("/var/lib/a".into()));
        assert_eq!(dir("/var/lib/a:/var/lib/b"), Some("/var/lib/a".into()));
        assert_eq!(dir(""), None);
        assert_eq!(dir("a"), None);
    }

    #[test]
    #[cfg(target_os = "linux")]
    fn something_else_in_place_of_the_state_file_is_not_used() {
        let dir = tempfile::tempdir().unwrap();
        let file = dir.path().join("alerts.json");
        let other = dir.path().join("other");
        let line = r#"[{"dataset":"d","code":"disk-low","since":1}]"#;
        std::fs::write(&other, line).unwrap();
        for name in ["alerts.json", "alerts.new"] {
            std::os::unix::fs::symlink(&other, dir.path().join(name)).unwrap();
        }
        assert!(load(&file).is_empty());
        save(&file, b"[]").unwrap();
        assert_eq!(std::fs::read_to_string(&other).unwrap(), line);
        assert!(std::fs::symlink_metadata(&file).unwrap().is_file());
        // Nobody writes to it: an ordinary open would wait for ever.
        std::fs::remove_file(&file).unwrap();
        let mode = rustix::fs::Mode::from_raw_mode(0o600);
        rustix::fs::mknodat(rustix::fs::CWD, &file, rustix::fs::FileType::Fifo, mode, 0).unwrap();
        assert!(load(&file).is_empty());
    }

    #[test]
    fn a_state_file_that_answers_late_is_not_overwritten() {
        let dir = tempfile::tempdir().unwrap();
        let file = dir.path().join("alerts.json");
        let (d, fake) = watched("d");
        fake.1.lock().unwrap().as_mut().unwrap().refuses_new_files = true;
        let mut w = Watcher::new(vec![d], Some(file.clone()), OpenAlerts::default());
        let (answer, late) = channel::<Vec<Stored>>();
        w.earlier.start(S(0), move || late.recv().unwrap());
        w.tick(S(0), 900);
        w.tick(S(15), 915);
        assert!(!file.exists() && w.unsaved);
        let stored = Stored {
            dataset: "d".to_owned(),
            code: AlertCode::NewFilesRefused,
            since: 500,
            waiting: false,
        };
        answer.send(vec![stored]).unwrap();
        while w.earlier.running.is_some() {
            w.tick(S(30), 930);
        }
        assert_eq!(w.open.get()[0].since, 500);
        assert_eq!(w.open.last_look(), 930);
        w.finish();
        assert!(std::fs::read_to_string(&file).unwrap().contains("500"));
    }

    #[test]
    fn a_state_that_cannot_be_saved_stops_nothing() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(dir.path().join("state"), b"a file in the way").unwrap();
        let (d, fake) = watched("d");
        fake.1.lock().unwrap().as_mut().unwrap().refuses_new_files = true;
        let open = OpenAlerts::default();
        let file = dir.path().join("state/alerts.json");
        let mut w = Watcher::new(vec![d], Some(file), open.clone());
        for n in 0..50 {
            w.tick(S(n), 0);
            std::thread::sleep(Duration::from_millis(1));
        }
        assert!(w.save_failed);
        assert_eq!(codes(&open), [AlertCode::NewFilesRefused]);
    }

    #[test]
    fn a_question_that_hangs_is_asked_once() {
        let (release, blocked) = channel::<()>();
        let mut aside = Aside::new();
        assert!(aside.start(S(1), move || blocked.recv().is_ok()));
        assert!(!aside.start(S(2), || true));
        assert_eq!(aside.take(), None);
        assert_eq!(aside.waiting(S(70)), Some(S(69)));
        release.send(()).unwrap();
        let answer = loop {
            if let Some(answer) = aside.take() {
                break answer;
            }
            std::thread::yield_now();
        };
        assert!(answer && aside.waiting(S(80)).is_none());
    }

    #[test]
    fn a_disk_that_always_answers_late_can_be_full() {
        let full = Space {
            free: 0,
            total: GIB,
            free_files: 0,
            total_files: 0,
        };
        let mut d = Dir {
            path: PathBuf::new(),
            question: Aside::new(),
            last: None,
            errors: (0, false),
            answered: false,
        };
        let (_owed, blocked) = channel::<()>();
        d.question.start(S(15), move || {
            let _ = blocked.recv();
            Ok(None)
        });
        assert_eq!(d.answer(S(15)), SpaceAnswer::Waiting(S(0)));
        // The answer to the question before came just now, in time for this look and no other.
        d.hear(Some(Ok(Some(full))));
        assert_eq!(d.answer(S(15)), SpaceAnswer::Known(full));
        assert_eq!(d.answer(S(30)), SpaceAnswer::Waiting(S(15)));
    }

    #[test]
    #[cfg(target_os = "linux")]
    fn the_space_of_a_directory_is_read() {
        let dir = tempfile::tempdir().unwrap();
        let mut d = Dir {
            path: dir.path().to_owned(),
            question: Aside::new(),
            last: None,
            errors: (0, false),
            answered: false,
        };
        while !matches!(d.answer(S(1)), SpaceAnswer::Known(s) if s.total > 0) {
            d.ask(S(1));
            d.listen(S(1), Instant::now() + S(1));
        }
        assert!(space_of(Path::new("/does/not/exist")).is_err());
    }

    /// A list that goes to others must not leave out what an earlier run knew.
    #[test]
    fn the_first_list_for_others_waits_until_everything_was_asked() {
        let open = OpenAlerts::default();
        let mut w = Watcher::new(Vec::new(), None, open.clone());
        w.backups = Backups::NotYet;
        w.publish(S(15), 9);
        assert_eq!((open.last_look(), open.look_at().1), (9, 0));
        w.publish(SETTLE, 10);
        assert_eq!(open.look_at().1, 10);
        w.backups = Backups::NoNote;
        w.publish(S(15), 11);
        assert_eq!(open.look_at().1, 11);
    }
}
