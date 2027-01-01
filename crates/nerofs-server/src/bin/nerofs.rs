// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Mohamed-DN and NeroFS contributors
// Additional permission under AGPL-3.0 section 7: NeroFS Plugin Exception 1.0 (LICENSE-EXCEPTION.md)

//! `nerofs`: shows and changes a running server over its local admin socket (ADR-0020). It has no
//! rights of its own; the server checks everything.

use std::fmt::Write as _;
use std::io::{self, IsTerminal, Write as _};
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use http_body_util::{BodyExt, Full, Limited};
use hyper::body::Bytes as Body;
use hyper::{Method, Request, header};
use hyper_util::rt::TokioIo;
use jiff::tz::TimeZone;
use nerofs_api::audit::{
    AuditCheck, AuditEntry, AuditFault, AuditFaultKind, AuditGroup, AuditKind, AuditName,
    AuditPage, AuditVerify, groups,
};
use nerofs_api::{
    Alert, ApiError, Bytes, ChangesOk, DEFAULT_SOCKET, DatasetState, DatasetStatus, ErrorReply,
    FileKind, FolderEntry, FolderPage, Job, JobAction, JobResult, JobState, LimitsPatch,
    NeroNetAlerts, NeroNetSetting, Quota, QuotaAccounting, QuotaChange, QuotaPage, RecoveredPath,
    Scrub, ScrubActivity, ScrubCheck, ScrubResult, ScrubStart, Snapshot, SnapshotCreate,
    SnapshotDelete, SnapshotKeep, SnapshotList, SnapshotOrigin, SnapshotPlan, SnapshotRecover,
    SpaceChange, SpaceCreate, SpaceLimit, SpaceList, SpaceWhich, Status, Subject, Usage,
    VersionList, path,
};
use serde::Serialize;
use serde::de::DeserializeOwned;
use serde_json::{Value, json};

/// Refused or failed.
const EXIT_FAILURE: u8 = 1;
/// Wrong usage.
const EXIT_USAGE: u8 = 2;
/// No server answers, or it does not let this user in.
const EXIT_UNREACHABLE: u8 = 3;
/// The command worked and found something wrong.
const EXIT_PROBLEM: u8 = 4;

/// A dataset can have so many more snapshots when the first warning comes.
const FEW_SNAPSHOTS_LEFT: usize = 16;

/// Longest wait for one answer; the server closes a connection after 60 seconds.
const ANSWER_TIMEOUT: Duration = Duration::from_secs(70);
/// Longest pause between two questions about a job.
const LONGEST_PAUSE: Duration = Duration::from_secs(1);
/// How often a question about a job may get lost before `nerofs` gives up.
const MAX_LOST_QUESTIONS: u32 = 5;
/// If the server has not looked for alerts for this many seconds, it no longer does.
const ALERTS_TOO_OLD: i64 = 300;
/// Largest answer that is read. A page of quotas is far smaller.
const MAX_ANSWER_BYTES: usize = 4 * 1024 * 1024;

const USAGE: &str = "\
Shows and changes a running NeroFS server on this machine. Run it with sudo.

Usage: nerofs status [DATASET]
       nerofs quota list DATASET
       nerofs quota show DATASET (--total | --user UID | --group GID)
       nerofs quota on | off | check | repair DATASET
       nerofs quota set DATASET (--total | --user UID | --group GID)
                        [--space SIZE|none] [--files NUMBER|none]
       nerofs backup-image make DATASET
       nerofs backup-image release DATASET ID
       nerofs snapshot list DATASET
       nerofs snapshot create DATASET NAME
       nerofs snapshot delete DATASET NAME [--confirm NAME]
       nerofs snapshot keep | release DATASET NAME
       nerofs snapshot versions DATASET PATH
       nerofs snapshot files DATASET NAME [FOLDER]
       nerofs snapshot recover DATASET NAME PATH [--to FOLDER]
       nerofs scrub status [DATASET]
       nerofs scrub start DATASET [--s3-full]
       nerofs scrub stop DATASET
       nerofs audit list DATASET [--kind KIND,...] [--path TEXT] [--user UID]
                        [--since WHEN] [--until WHEN] [--count NUMBER]
       nerofs audit verify DATASET [--head HEAD]
       nerofs space list
       nerofs space create NAME --size SIZE [--beside-closed]
       nerofs space limit NAME --size SIZE [--id NUMBER]
       nerofs space close | open NAME [--id NUMBER]
       nerofs changes ok DATASET [--keep]
       nerofs alerts neronet [on [--node-socket PATH] | off]
       nerofs --version | --help

Commands:
  status        Whether each dataset works, its free space, what needs you and what to do
  quota list    What each user and group uses, and the limits
  quota show    The same for one user, one group or the whole dataset
  quota on      Count what everybody uses, which limits need. Writing to the dataset
                waits until the count is done
  quota off     Stop counting; the limits must be removed first
  quota check   Count again and compare. Changes nothing, and nobody waits
  quota repair  Count again and correct the numbers. Writing waits, as for `on`
  quota set     Limit space, or the number of files, folders and links. What you leave
                out stays as it is; `none` removes a limit
  backup-image make     Keep the dataset as it is now in directories that a backup reads, without a stop.
                        It takes the place of the one before and is removed after 24 hours
  backup-image release  Remove it, when the backup has read it
  snapshot list    Every snapshot, who took it and when, and what the schedule does next
  snapshot create  Keep the dataset as it is now. It is on the same disks, so it is no backup
  snapshot delete  Delete one for good, also one of the schedule. Asks for its name first
  snapshot keep    Keep one of the schedule until you delete it yourself
  snapshot release  Give it back to the schedule, which removes it when it is not needed
  snapshot versions  Which versions of a file or folder the snapshots have. PATH begins at the
                top of the dataset
  snapshot files   What a folder held then; without FOLDER, the top of the dataset
  snapshot recover  Bring one file or folder back, beside that of today: nothing is replaced.
                It goes where it was, or into the folder given with --to
  scrub status  When the stored data was last checked, and whether damage was found
  scrub start   Check everything now, in the background and at the configured pace, or go
                on with a check that was stopped
  scrub stop    Stop checking for a day, or until `scrub start`
  audit list    Who made, changed or deleted what, the newest first, if [audit] of the
                configuration records it. That you looked is recorded too
  audit verify  Whether that record is whole
  space list    The file spaces of single persons, open and closed, and what they use
  space create  Make a space with a limit, for the zones in [spaces] of the configuration
  space limit   Change the limit. A space that holds more keeps its files and cannot grow
  space close   End the access. The files stay, and nobody else gets the name by accident
  space open    Let a closed space be used again
  changes ok    The alert many-changes was no accident and no attack: end it, and give its
                snapshots back to the schedule
  alerts neronet
                Whether what needs you also goes to the NeroNet node on this machine, which
                can bring it to your phone. No names of files, folders or datasets go there

Options:
  --total | --user UID | --group GID   The whole dataset, or a user or group by number
  --space SIZE     A number and a unit: 500GB (1000s) or 500GiB (1024s)
  --size SIZE      The limit of a space, written the same way
  --id NUMBER      Which space, when several closed ones have one name
  --beside-closed  Give the name of a closed space to a new one; both keep their own files
  --keep           With `changes ok`: keep them until you delete them
  --s3-full        Also read the whole copy in the S3 store, which may charge for it
  --kind KIND      made, deleted, renamed, written, changed, admin or record; some of them
                   with commas between them. Or read, refused: these are never together
                   with the others
  --path TEXT      Only names with this in them, such as /photos/2026 or .jpg
  --since WHEN     2026-12-24, 2026-12-24T18:30, or so long ago: 30min, 12h, 7d
  --until WHEN     The same. A day counts to its end
  --count NUMBER   How many events, 100 if left out
  --head HEAD      Also look whether the record once ended so: RECORD:NUMBER:HASH. An older copy
                   of the server's log on another machine has such lines (record_head)
  --yes            Do not ask before `quota on`, `quota repair` and `--s3-full`
  --to FOLDER      An existing folder for what `snapshot recover` brings back
  --confirm NAME   The name of the snapshot once more, to delete it without a question
  --node-socket PATH   Where that node takes alerts (default /run/neronet/storage.sock)
  --output json    Print the server's answer as JSON
  --socket PATH    The admin socket (default /run/nerofs/admin.sock)

Exit status: 0 done, 1 refused or failed, 2 wrong usage, 3 no server answers or it does
not let you in, 4 the command worked and found a problem.";

/// Commands that people will look for and that cannot work yet, with the reason.
const NOT_YET: [(&str, &str); 2] = [
    (
        "erase",
        "Secure erase has no command yet. It needs an encrypted dataset in object mode.",
    ),
    (
        "gc",
        "There is no command for this. A dataset in object mode frees the space of deleted files by itself, see \
         gc_interval_secs; a native one frees it at once.",
    ),
];

#[derive(Debug, Clone, PartialEq, Eq)]
enum Action {
    Status(Option<String>),
    QuotaList(String),
    QuotaShow(String, Subject),
    QuotaSet(String, Subject, LimitsPatch),
    QuotaJob(String, JobAction),
    ImageMake(String),
    /// Dataset and id.
    ImageRelease(String, String),
    SnapshotList(String),
    SnapshotCreate(String, String),
    /// Dataset, name, and the name once more.
    SnapshotDelete(String, String, Option<String>),
    /// Dataset, name of the snapshot, and whether the schedule leaves it alone.
    SnapshotKeep(String, String, bool),
    /// Dataset, and whether the snapshot of the alert stays kept.
    ChangesOk(String, bool),
    /// Dataset and path.
    SnapshotVersions(String, String),
    /// Dataset, name of the snapshot and folder.
    SnapshotFiles(String, String, String),
    /// Dataset, name of the snapshot, path, and the folder to put it in.
    SnapshotRecover(String, String, String, Option<String>),
    AuditList(String, AuditSearch),
    /// Dataset, and where a record once ended.
    AuditVerify(String, Option<String>),
    ScrubStatus(Option<String>),
    ScrubStart(String, ScrubStart),
    ScrubStop(String),
    NeroNet(Option<NeroNetSetting>),
    SpaceList,
    SpaceCreate(SpaceCreate),
    SpaceLimit(String, SpaceLimit),
    /// Whether to open it, its name and its number.
    SpaceAccess(bool, String, SpaceWhich),
}

/// What `audit list` looks for.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
struct AuditSearch {
    kinds: Vec<AuditGroup>,
    path: Option<String>,
    uid: Option<u32>,
    since: Option<String>,
    until: Option<String>,
    count: Option<usize>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct Invocation {
    action: Action,
    socket: PathBuf,
    json: bool,
    yes: bool,
}

#[derive(Debug, PartialEq, Eq)]
enum Parsed {
    Run(Invocation),
    Help,
    Version,
    /// A command that does not exist yet, with the reason.
    NotYet(&'static str),
    Invalid(String),
}

/// Everything on the command line that is not a plain word.
#[derive(Default)]
struct Options {
    subject: Option<Subject>,
    patch: LimitsPatch,
    socket: Option<PathBuf>,
    node_socket: Option<String>,
    confirm: Option<String>,
    to: Option<String>,
    search: AuditSearch,
    head: Option<String>,
    json: bool,
    yes: bool,
    s3_full: bool,
    size: Option<Bytes>,
    space: Option<u32>,
    beside_closed: bool,
    keep: bool,
}

fn parse(args: &[String]) -> Parsed {
    // First: these take no options yet, and "unknown option" would hide the reason.
    if let [first, second, ..] = args
        && first == "snapshot"
        && matches!(second.as_str(), "restore" | "rollback")
    {
        return Parsed::NotYet(
            "No command takes the whole dataset back to a snapshot yet. One file or folder comes back with: nerofs \
             snapshot recover",
        );
    }
    if let Some(first) = args.first()
        && let Some((_, why)) = NOT_YET.iter().find(|(name, _)| name == first)
    {
        return Parsed::NotYet(why);
    }
    let mut words: Vec<&str> = Vec::new();
    let mut options = Options::default();
    let mut rest = args.iter().map(String::as_str);
    while let Some(arg) = rest.next() {
        if !arg.starts_with('-') {
            words.push(arg);
            continue;
        }
        if matches!(arg, "-h" | "--help") {
            return Parsed::Help;
        }
        if matches!(arg, "-V" | "--version") {
            return Parsed::Version;
        }
        let (name, value) = match arg.split_once('=') {
            Some((name, value)) => (name, Some(value)),
            None => (arg, None),
        };
        if let Err(message) = option(name, value, &mut rest, &mut options) {
            return Parsed::Invalid(message);
        }
    }
    if let Some(first) = words.first()
        && let Some((_, why)) = NOT_YET.iter().find(|(name, _)| name == first)
    {
        return Parsed::NotYet(why);
    }
    match command(&words, &options) {
        Ok(action) => Parsed::Run(Invocation {
            action,
            socket: options.socket.unwrap_or_else(|| DEFAULT_SOCKET.into()),
            json: options.json,
            yes: options.yes,
        }),
        Err(message) => Parsed::Invalid(message),
    }
}

fn option<'a>(
    name: &str,
    inline: Option<&'a str>,
    rest: &mut impl Iterator<Item = &'a str>,
    options: &mut Options,
) -> Result<(), String> {
    if matches!(
        name,
        "--total" | "--yes" | "--s3-full" | "--beside-closed" | "--keep"
    ) {
        if inline.is_some() {
            return Err(format!("{name} takes no value"));
        }
        if name == "--keep" {
            options.keep = true;
            return Ok(());
        }
        if name == "--s3-full" {
            options.s3_full = true;
            return Ok(());
        }
        if name == "--beside-closed" {
            options.beside_closed = true;
            return Ok(());
        }
        if name == "--yes" {
            options.yes = true;
            return Ok(());
        }
        return set_subject(options, Subject::Dataset);
    }
    if !matches!(
        name,
        "--user"
            | "--group"
            | "--space"
            | "--files"
            | "--output"
            | "--socket"
            | "--node-socket"
            | "--confirm"
            | "--size"
            | "--id"
            | "--to"
            | "--kind"
            | "--path"
            | "--since"
            | "--until"
            | "--count"
            | "--head"
    ) {
        return Err(format!("unknown option: {}", clean(name)));
    }
    let value = inline
        .or_else(|| rest.next())
        .ok_or_else(|| format!("{name} needs a value"))?;
    let twice = || Err(format!("{name} is given twice"));
    match name {
        "--user" => set_subject(options, Subject::User(id(name, value)?)),
        "--group" => set_subject(options, Subject::Group(id(name, value)?)),
        "--space" => {
            let limit = if value == "none" {
                None
            } else {
                Some(size(name, value)?)
            };
            if options.patch.space_limit.replace(limit).is_some() {
                return twice();
            }
            Ok(())
        }
        "--files" => {
            let limit = if value == "none" {
                None
            } else {
                Some(value.parse().map_err(|_| {
                    "--files needs a whole number, or `none` to remove the limit".to_owned()
                })?)
            };
            if options.patch.files_limit.replace(limit).is_some() {
                return twice();
            }
            Ok(())
        }
        "--size" => {
            if options.size.replace(size(name, value)?).is_some() {
                return twice();
            }
            Ok(())
        }
        "--id" => {
            let id = value
                .parse()
                .map_err(|_| "--id needs a number; `nerofs space list` shows it".to_owned())?;
            if options.space.replace(id).is_some() {
                return twice();
            }
            Ok(())
        }
        "--kind" => {
            if !options.search.kinds.is_empty() {
                return twice();
            }
            options.search.kinds = groups(value).map_err(|e| e.to_string())?;
            Ok(())
        }
        "--path" => once(&mut options.search.path, name, value.to_owned()),
        "--since" => once(&mut options.search.since, name, value.to_owned()),
        "--until" => once(&mut options.search.until, name, value.to_owned()),
        "--head" => once(&mut options.head, name, value.to_owned()),
        "--count" => {
            let count = value.parse().ok().filter(|n| *n > 0);
            let count = count.ok_or_else(|| "--count needs a number above 0".to_owned())?;
            once(&mut options.search.count, name, count)
        }
        "--output" => match value {
            "json" => {
                options.json = true;
                Ok(())
            }
            "text" => {
                options.json = false;
                Ok(())
            }
            _ => Err("--output is `text` or `json`".to_owned()),
        },
        "--confirm" => {
            if options.confirm.replace(value.to_owned()).is_some() {
                return twice();
            }
            Ok(())
        }
        "--to" => {
            if options.to.replace(value.to_owned()).is_some() {
                return twice();
            }
            Ok(())
        }
        "--node-socket" => {
            if options.node_socket.replace(value.to_owned()).is_some() {
                return twice();
            }
            Ok(())
        }
        _ => {
            if options.socket.replace(value.into()).is_some() {
                return twice();
            }
            Ok(())
        }
    }
}

fn once<T>(place: &mut Option<T>, name: &str, value: T) -> Result<(), String> {
    match place.replace(value) {
        None => Ok(()),
        Some(_) => Err(format!("{name} is given twice")),
    }
}

fn set_subject(options: &mut Options, subject: Subject) -> Result<(), String> {
    match options.subject.replace(subject) {
        None => Ok(()),
        Some(_) => Err("give one of --total, --user and --group, once".to_owned()),
    }
}

fn id(option: &str, value: &str) -> Result<u32, String> {
    value.parse().map_err(|_| {
        format!("{option} needs a number; `id NAME` on the client shows the numbers of a user")
    })
}

/// A size with a unit. A bare `G` is refused, because it means two different sizes.
fn size(option: &str, text: &str) -> Result<Bytes, String> {
    let end = text
        .find(|c: char| !c.is_ascii_digit())
        .unwrap_or(text.len());
    let (digits, unit) = text.split_at(end);
    let number: u128 = digits.parse().map_err(|_| {
        let none = if option == "--space" {
            ", or `none`"
        } else {
            ""
        };
        format!("{option} needs a whole number and a unit, for example 500GB{none}")
    })?;
    let upper = unit.to_ascii_uppercase();
    let factor: u128 = match upper.as_str() {
        "B" => 1,
        "KB" => 1000,
        "MB" => 1000_u128.pow(2),
        "GB" => 1000_u128.pow(3),
        "TB" => 1000_u128.pow(4),
        "PB" => 1000_u128.pow(5),
        "KIB" => 1 << 10,
        "MIB" => 1 << 20,
        "GIB" => 1 << 30,
        "TIB" => 1 << 40,
        "PIB" => 1 << 50,
        "K" | "M" | "G" | "T" | "P" => {
            return Err(format!(
                "write {digits}{upper}B (counted in thousands) or {digits}{upper}iB (counted in 1024s)"
            ));
        }
        "" => {
            return Err(format!(
                "which unit? For example {digits}GB, or {digits}B for bytes"
            ));
        }
        _ => {
            return Err(
                "units are B, KB, MB, GB, TB, PB and KiB, MiB, GiB, TiB, PiB, with a whole number"
                    .to_owned(),
            );
        }
    };
    number
        .checked_mul(factor)
        .map(Bytes)
        .ok_or_else(|| format!("{option} is too large"))
}

fn command(words: &[&str], options: &Options) -> Result<Action, String> {
    let has_subject = options.subject.is_some();
    let has_limits = options.patch != LimitsPatch::default();
    let subject = || {
        options
            .subject
            .ok_or_else(|| "say whose: --total, --user UID or --group GID".to_owned())
    };
    let search = || {
        let uid = match options.subject {
            None => None,
            Some(Subject::User(uid)) => Some(uid),
            Some(_) => return Err("the record is searched by --user only".to_owned()),
        };
        Ok(AuditSearch {
            uid,
            ..options.search.clone()
        })
    };
    let limit = || {
        options
            .size
            .ok_or_else(|| "how large? For example --size 100GB".to_owned())
    };
    let action = match words {
        [] => return Err("no command given".to_owned()),
        ["status"] => Action::Status(None),
        ["status", dataset] => Action::Status(Some(name(dataset)?)),
        ["quota", verb, dataset] => {
            let dataset = name(dataset)?;
            match *verb {
                "list" => Action::QuotaList(dataset),
                "show" => Action::QuotaShow(dataset, subject()?),
                "set" => {
                    let subject = subject()?;
                    if !has_limits {
                        return Err("nothing to set: give --space, --files or both".to_owned());
                    }
                    Action::QuotaSet(dataset, subject, options.patch)
                }
                "on" => Action::QuotaJob(dataset, JobAction::QuotaOn),
                "off" => Action::QuotaJob(dataset, JobAction::QuotaOff),
                "check" => Action::QuotaJob(dataset, JobAction::QuotaCheck),
                "repair" => Action::QuotaJob(dataset, JobAction::QuotaRepair),
                _ => return Err(format!("unknown command: quota {}", clean(verb))),
            }
        }
        ["quota"] => {
            return Err("quota needs list, show, set, on, off, check or repair".to_owned());
        }
        ["quota", verb] => {
            return Err(format!(
                "quota {} needs the name of a dataset; `nerofs status` lists them",
                clean(verb)
            ));
        }
        ["backup-image", "make", dataset] => Action::ImageMake(name(dataset)?),
        ["backup-image", "release", dataset, id] => {
            Action::ImageRelease(name(dataset)?, image_id(id)?)
        }
        ["backup-image", "release", _] => {
            return Err("which image? Give its id after the name of the dataset".to_owned());
        }
        ["backup-image", "make" | "release"] => {
            return Err(
                "backup-image needs the name of a dataset; `nerofs status` lists them".to_owned(),
            );
        }
        ["backup-image"] => return Err("backup-image needs make or release".to_owned()),
        ["backup-image", verb, ..] if !matches!(*verb, "make" | "release") => {
            return Err(format!("unknown command: backup-image {}", clean(verb)));
        }
        ["snapshot", "list", dataset] => Action::SnapshotList(name(dataset)?),
        ["snapshot", "create", dataset, new] => {
            Action::SnapshotCreate(name(dataset)?, (*new).to_owned())
        }
        ["snapshot", "delete", dataset, old] => {
            Action::SnapshotDelete(name(dataset)?, (*old).to_owned(), options.confirm.clone())
        }
        ["snapshot", verb @ ("keep" | "release"), dataset, old] => {
            Action::SnapshotKeep(name(dataset)?, (*old).to_owned(), *verb == "keep")
        }
        ["snapshot", "versions", dataset, path] => {
            Action::SnapshotVersions(name(dataset)?, (*path).to_owned())
        }
        ["snapshot", "files", dataset, old] => {
            Action::SnapshotFiles(name(dataset)?, (*old).to_owned(), "/".to_owned())
        }
        ["snapshot", "files", dataset, old, folder] => {
            Action::SnapshotFiles(name(dataset)?, (*old).to_owned(), (*folder).to_owned())
        }
        ["snapshot", "recover", dataset, old, path] => Action::SnapshotRecover(
            name(dataset)?,
            (*old).to_owned(),
            (*path).to_owned(),
            options.to.clone(),
        ),
        ["snapshot", "versions", _] => {
            return Err("of which file or folder? Give its path after the dataset".to_owned());
        }
        ["snapshot", "recover", _, _] => {
            return Err("which file or folder? Give its path after the snapshot".to_owned());
        }
        [
            "snapshot",
            "create" | "delete" | "keep" | "release" | "files" | "recover",
            _,
        ] => {
            return Err("which snapshot? Give its name after that of the dataset".to_owned());
        }
        [
            "snapshot",
            verb @ ("list" | "create" | "delete" | "keep" | "release" | "versions" | "files"
            | "recover"),
        ] => {
            return Err(format!(
                "snapshot {verb} needs the name of a dataset; `nerofs status` lists them"
            ));
        }
        ["snapshot"] => {
            return Err(
                "snapshot needs list, create, delete, keep, release, versions, files or recover"
                    .to_owned(),
            );
        }
        ["snapshot", verb, ..]
            if !matches!(
                *verb,
                "list"
                    | "create"
                    | "delete"
                    | "keep"
                    | "release"
                    | "versions"
                    | "files"
                    | "recover"
            ) =>
        {
            return Err(format!("unknown command: snapshot {}", clean(verb)));
        }
        ["audit", "list", dataset] => Action::AuditList(name(dataset)?, search()?),
        ["audit", "verify", dataset] => Action::AuditVerify(name(dataset)?, options.head.clone()),
        ["audit", verb @ ("list" | "verify")] => {
            return Err(format!(
                "audit {verb} needs the name of a dataset; `nerofs status` lists them"
            ));
        }
        ["audit"] => return Err("audit needs list or verify".to_owned()),
        ["audit", verb, ..] if !matches!(*verb, "list" | "verify") => {
            return Err(format!("unknown command: audit {}", clean(verb)));
        }
        ["scrub", "status"] => Action::ScrubStatus(None),
        ["scrub", "status", dataset] => Action::ScrubStatus(Some(name(dataset)?)),
        ["scrub", "start", dataset] => {
            let start = ScrubStart {
                s3_full: options.s3_full,
            };
            Action::ScrubStart(name(dataset)?, start)
        }
        ["scrub", "stop", dataset] => Action::ScrubStop(name(dataset)?),
        ["scrub", verb @ ("start" | "stop")] => {
            return Err(format!(
                "scrub {verb} needs the name of a dataset; `nerofs status` lists them"
            ));
        }
        ["scrub"] => return Err("scrub needs status, start or stop".to_owned()),
        ["scrub", verb] | ["scrub", verb, _] if !matches!(*verb, "status" | "start" | "stop") => {
            return Err(format!("unknown command: scrub {}", clean(verb)));
        }
        ["space", "list"] => Action::SpaceList,
        ["space", "create", new] => Action::SpaceCreate(SpaceCreate {
            name: space_name(new)?,
            space_limit: limit()?,
            beside_closed: options.beside_closed,
        }),
        ["space", "limit", which] => Action::SpaceLimit(
            space_name(which)?,
            SpaceLimit {
                id: options.space,
                space_limit: limit()?,
            },
        ),
        ["space", verb @ ("open" | "close"), which] => Action::SpaceAccess(
            *verb == "open",
            space_name(which)?,
            SpaceWhich { id: options.space },
        ),
        ["space", verb @ ("create" | "limit" | "open" | "close")] => {
            return Err(format!("space {verb} needs the name of a space"));
        }
        ["space", "delete" | "remove", ..] => {
            return Err(
                "no command deletes a space; `space close` ends the access. docs/OPERATIONS.md, section 5.11, says how to \
                 delete the files of a closed one"
                    .to_owned(),
            );
        }
        ["space"] => return Err("space needs list, create, limit, close or open".to_owned()),
        ["space", verb, ..] if !matches!(*verb, "list" | "create" | "limit" | "open" | "close") => {
            return Err(format!("unknown command: space {}", clean(verb)));
        }
        ["changes", "ok", dataset] => Action::ChangesOk(name(dataset)?, options.keep),
        ["changes", "ok"] => {
            return Err(
                "changes ok needs the name of a dataset; `nerofs status` lists them".to_owned(),
            );
        }
        ["changes"] => return Err("changes needs ok".to_owned()),
        ["changes", verb, ..] if *verb != "ok" => {
            return Err(format!("unknown command: changes {}", clean(verb)));
        }
        ["alerts", "neronet"] => Action::NeroNet(None),
        ["alerts", "neronet", verb @ ("on" | "off")] => Action::NeroNet(Some(NeroNetSetting {
            enabled: *verb == "on",
            socket: options.node_socket.clone(),
        })),
        ["alerts"] => {
            return Err(
                "`nerofs status` shows the alerts; `nerofs alerts neronet` says whether they go to NeroNet"
                    .to_owned(),
            );
        }
        ["alerts", "neronet", verb] => {
            return Err(format!(
                "`alerts neronet` takes on or off, not {}",
                clean(verb)
            ));
        }
        ["alerts", other] => {
            return Err(format!("unknown command: alerts {}", clean(other)));
        }
        [
            "status" | "quota" | "snapshot" | "scrub" | "alerts" | "space" | "audit" | "changes"
            | "backup-image",
            ..,
        ] => {
            return Err("too many words".to_owned());
        }
        [other, ..] => return Err(format!("unknown command: {}", clean(other))),
    };
    // An option without effect is a misunderstanding, so it is an error.
    let asks = matches!(
        action,
        Action::QuotaJob(_, JobAction::QuotaOn | JobAction::QuotaRepair)
            | Action::ScrubStart(_, ScrubStart { s3_full: true })
    );
    if options.yes && matches!(action, Action::SnapshotDelete(..)) {
        return Err("--yes does not delete anything; use --confirm NAME".to_owned());
    }
    if options.size.is_some() && !matches!(action, Action::SpaceCreate(_) | Action::SpaceLimit(..))
    {
        return Err("--size belongs to `space create` and `space limit`".to_owned());
    }
    if options.space.is_some()
        && !matches!(action, Action::SpaceLimit(..) | Action::SpaceAccess(..))
    {
        return Err("--id belongs to `space limit`, `space close` and `space open`".to_owned());
    }
    if options.beside_closed && !matches!(action, Action::SpaceCreate(_)) {
        return Err("--beside-closed belongs to `space create`".to_owned());
    }
    if options.confirm.is_some() && !matches!(action, Action::SnapshotDelete(..)) {
        return Err("--confirm belongs to `snapshot delete`".to_owned());
    }
    if options.to.is_some() && !matches!(action, Action::SnapshotRecover(..)) {
        return Err("--to belongs to `snapshot recover`".to_owned());
    }
    if options.yes && !asks {
        return Err("--yes belongs to `quota on`, `quota repair` and `--s3-full`".to_owned());
    }
    if options.keep && !matches!(action, Action::ChangesOk(..)) {
        return Err("--keep belongs to `changes ok`".to_owned());
    }
    if options.s3_full && !matches!(action, Action::ScrubStart(..)) {
        return Err("--s3-full belongs to `scrub start`".to_owned());
    }
    let turns_on = matches!(&action, Action::NeroNet(Some(s)) if s.enabled);
    if options.node_socket.is_some() && !turns_on {
        return Err("--node-socket belongs to `alerts neronet on`".to_owned());
    }
    if has_limits && !matches!(action, Action::QuotaSet(..)) {
        return Err("--space and --files belong to `quota set`".to_owned());
    }
    if options.search != AuditSearch::default() && !matches!(action, Action::AuditList(..)) {
        return Err(
            "--kind, --path, --since, --until and --count belong to `audit list`".to_owned(),
        );
    }
    if options.head.is_some() && !matches!(action, Action::AuditVerify(..)) {
        return Err("--head belongs to `audit verify`".to_owned());
    }
    if has_subject
        && !matches!(
            action,
            Action::QuotaSet(..) | Action::QuotaShow(..) | Action::AuditList(..)
        )
    {
        return Err(
            "--total, --user and --group belong to `quota show` and `quota set`, --user also to `audit list`"
                .to_owned(),
        );
    }
    Ok(action)
}

/// As for a dataset: it goes into a request path.
fn image_id(text: &str) -> Result<String, String> {
    if text.len() == 32 && text.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f')) {
        Ok(text.to_owned())
    } else {
        Err(format!("{} is not the id of a backup image", clean(text)))
    }
}

/// A dataset name goes into a request path, so it has to be one.
fn name(text: &str) -> Result<String, String> {
    let valid = text
        .bytes()
        .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_' || b == b'-');
    if valid && !text.is_empty() {
        Ok(text.to_owned())
    } else {
        Err(format!(
            "{} is not the name of a dataset; `nerofs status` lists them",
            clean(text)
        ))
    }
}

/// The same for a space. The server knows the rest of the rules.
fn space_name(text: &str) -> Result<String, String> {
    name(text).map_err(|_| {
        "the name of a space has small letters without accents, digits and -, for example anna"
            .to_owned()
    })
}

/// How a command ends when it does not work.
#[derive(Debug)]
struct Failure {
    exit: u8,
    error: ApiError,
}

impl Failure {
    fn new(exit: u8, code: &str, message: impl Into<String>, next_step: impl Into<String>) -> Self {
        Self {
            exit,
            error: ApiError {
                code: code.to_owned(),
                message: message.into(),
                next_step: next_step.into(),
                request_id: String::new(),
            },
        }
    }

    /// Whether the same question can be answered in a moment.
    fn may_pass(&self) -> bool {
        matches!(
            self.error.code.as_str(),
            "connection_lost" | "too_many_requests"
        )
    }

    /// The connection broke after the request was sent.
    fn lost(what: &str) -> Self {
        Self::new(
            EXIT_UNREACHABLE,
            "connection_lost",
            format!("the server did not answer ({what})"),
            "If this was a change, it may have been made: look before you repeat it. \
             Then: systemctl status nerofs",
        )
    }
}

/// An answer: what this program understands of it, and all of it.
struct Reply<T> {
    known: T,
    all: Value,
}

struct Client {
    socket: PathBuf,
}

impl Client {
    async fn call<T: DeserializeOwned>(
        &self,
        method: Method,
        path: &str,
        body: Option<&impl Serialize>,
    ) -> Result<Reply<T>, Failure> {
        let stream = tokio::net::UnixStream::connect(&self.socket)
            .await
            .map_err(|e| unreachable(&self.socket, &e))?;
        let bad = |e: &dyn std::fmt::Display| {
            Failure::new(
                EXIT_FAILURE,
                "internal",
                e.to_string(),
                "Report this as a bug.",
            )
        };
        let body = match body {
            Some(b) => serde_json::to_vec(b).map_err(|e| bad(&e))?,
            None => Vec::new(),
        };
        let request = Request::builder()
            .method(method)
            .uri(path)
            .header(header::HOST, "localhost")
            .header(header::CONTENT_TYPE, "application/json")
            .body(Full::new(Body::from(body)))
            .map_err(|e| bad(&e))?;
        let exchange = async {
            let (mut sender, connection) =
                hyper::client::conn::http1::handshake(TokioIo::new(stream))
                    .await
                    .map_err(|e| Failure::lost(&e.to_string()))?;
            tokio::spawn(connection);
            let response = sender
                .send_request(request)
                .await
                .map_err(|e| Failure::lost(&e.to_string()))?;
            let status = response.status();
            let bytes = Limited::new(response.into_body(), MAX_ANSWER_BYTES)
                .collect()
                .await
                .map_err(|e| Failure::lost(&e.to_string()))?
                .to_bytes();
            Ok((status, bytes))
        };
        let (status, bytes) = tokio::time::timeout(ANSWER_TIMEOUT, exchange)
            .await
            .map_err(|_| Failure::lost("no answer in time"))??;
        let not_understood = |e: serde_json::Error| {
            Failure::new(
                EXIT_FAILURE,
                "not_understood",
                format!("the answer of the server is not understood: {e}"),
                "Is this command as new as the server? Compare `nerofs --version` and `nerofs-server \
                 --version`, and restart the server after an upgrade.",
            )
        };
        if status.is_success() {
            let all: Value = serde_json::from_slice(&bytes).map_err(not_understood)?;
            let known = T::deserialize(&all).map_err(not_understood)?;
            return Ok(Reply { known, all });
        }
        let reply: ErrorReply = serde_json::from_slice(&bytes).map_err(not_understood)?;
        Err(Failure {
            exit: if reply.error.code == "forbidden" {
                EXIT_UNREACHABLE
            } else {
                EXIT_FAILURE
            },
            error: reply.error,
        })
    }

    async fn get<T: DeserializeOwned>(&self, path: &str) -> Result<Reply<T>, Failure> {
        self.call(Method::GET, path, None::<&()>).await
    }

    async fn wait(
        &self,
        dataset: &str,
        mut job: Reply<Job>,
        quiet: bool,
    ) -> Result<Reply<Job>, Failure> {
        let mut pause = Duration::from_millis(50);
        let mut told = quiet;
        let mut failures = 0;
        while job.known.state == JobState::Running {
            if !told && pause == LONGEST_PAUSE {
                told = true;
                eprintln!(
                    "Working on dataset {dataset}. Ctrl-C stops waiting here, not the work; \
                     `sudo nerofs status` shows it."
                );
            }
            tokio::time::sleep(pause).await;
            pause = (pause * 2).min(LONGEST_PAUSE);
            let path = format!("/v1/datasets/{dataset}/jobs/{}", job.known.id);
            match self.get(&path).await {
                Ok(newer) => {
                    job = newer;
                    failures = 0;
                }
                // The work goes on, so a question that got lost is asked again.
                Err(e) if failures < MAX_LOST_QUESTIONS && e.may_pass() => {
                    failures += 1;
                    pause = LONGEST_PAUSE;
                }
                // Not there any more, or started again and without memory of this work.
                Err(e)
                    if matches!(
                        e.error.code.as_str(),
                        "unreachable" | "stopping" | "not_found"
                    ) =>
                {
                    return Err(Failure::new(
                        EXIT_UNREACHABLE,
                        "server_stopped",
                        "the server stopped before it said that this work was done",
                        format!(
                            "Your files are not affected. When the server runs again, look with \
                             `sudo nerofs status {dataset}` and run this command again."
                        ),
                    ));
                }
                // What the last answer says about its own request must not sound like the work ended.
                Err(e) if e.may_pass() => {
                    return Err(Failure::new(
                        EXIT_UNREACHABLE,
                        "lost_sight",
                        "the work was started, but the server no longer says how it goes",
                        format!(
                            "It goes on as long as the server runs. Look with: sudo nerofs status {dataset}"
                        ),
                    ));
                }
                Err(e) => return Err(e),
            }
        }
        if job.known.state == JobState::Unknown {
            return Err(Failure::new(
                EXIT_FAILURE,
                "not_understood",
                "the server says something about this work that this command does not know",
                "Use the `nerofs` of the same version as the server.",
            ));
        }
        Ok(job)
    }
}

fn unreachable(socket: &Path, e: &io::Error) -> Failure {
    let path = clean(&socket.display().to_string());
    match e.kind() {
        io::ErrorKind::PermissionDenied => Failure::new(
            EXIT_UNREACHABLE,
            "forbidden",
            "only root may manage this server",
            "Run the command with sudo.",
        ),
        io::ErrorKind::NotFound | io::ErrorKind::ConnectionRefused => Failure::new(
            EXIT_UNREACHABLE,
            "unreachable",
            format!("no NeroFS server answers at {path}"),
            format!(
                "Run `systemctl status nerofs`. If the server runs, it may still be starting, or \
                 still be the old one after an upgrade (restart it), or /etc/nerofs/nerofs.toml lacks \
                 these two lines (add them and restart the server):\n  \
                 [admin]\n  socket = \"{path}\""
            ),
        ),
        _ => Failure::new(
            EXIT_UNREACHABLE,
            "unreachable",
            format!("cannot connect to {path}: {e}"),
            "Run `systemctl status nerofs`.",
        ),
    }
}

/// Text that cannot move the cursor or change colors of the terminal.
fn clean(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    for c in text.chars() {
        // Also those that show nothing or turn the direction of the text around it.
        let unseen = matches!(c, '\u{200b}'..='\u{200f}' | '\u{202a}'..='\u{202e}' | '\u{2060}'..='\u{206f}' | '\u{feff}');
        if (c.is_control() && c != '\n') || unseen {
            out.extend(c.escape_unicode());
        } else {
            out.push(c);
        }
    }
    out
}

/// The same for a name in a line: nobody makes a line of their own with it.
fn one_line(text: &str) -> String {
    clean(text).replace('\n', "\\u{a}")
}

/// `12.3 GiB`, rounded down.
fn human(bytes: Bytes) -> String {
    const UNITS: [&str; 6] = ["KiB", "MiB", "GiB", "TiB", "PiB", "EiB"];
    let n = bytes.0;
    if n < 1024 {
        return format!("{n} B");
    }
    let mut unit = 1024_u128;
    let mut label = UNITS[0];
    for next in &UNITS[1..] {
        if n / unit < 1024 {
            break;
        }
        unit *= 1024;
        label = next;
    }
    let tenths = (n % unit) * 10 / unit;
    format!("{}.{tenths} {label}", n / unit)
}

fn whose(subject: Subject) -> String {
    match subject {
        Subject::Dataset => "whole dataset".to_owned(),
        Subject::User(id) => format!("user {id}"),
        Subject::Group(id) => format!("group {id}"),
    }
}

fn duration(seconds: u64) -> String {
    let (days, hours, minutes) = (seconds / 86400, seconds / 3600 % 24, seconds / 60 % 60);
    match (days, hours, minutes) {
        (0, 0, 0) => format!("{seconds} s"),
        (0, 0, m) => format!("{m} min"),
        (0, h, m) => format!("{h} h {m} min"),
        (d, h, _) => format!("{d} d {h} h"),
    }
}

fn is_urgent(alert: &Alert) -> bool {
    // What a newer server says in other words is not taken lightly.
    alert.severity != "warning" && alert.severity != "notice"
}

/// Whether the server no longer looks for alerts, so that none means nothing.
fn nobody_looks(status: &Status, now: i64) -> bool {
    status
        .alerts_checked_at
        .is_some_and(|at| now.saturating_sub(at) > ALERTS_TOO_OLD)
        && status.uptime_seconds > ALERTS_TOO_OLD.unsigned_abs()
}

/// Whether `nerofs status` ends with [`EXIT_PROBLEM`].
fn needs_somebody(status: &Status, now: i64) -> bool {
    let bad =
        |d: &DatasetStatus| d.state != DatasetState::Writable || d.alerts.iter().any(is_urgent);
    status.datasets.iter().any(bad) || nobody_looks(status, now)
}

/// `now` is the time in seconds since 1970.
fn status_text(status: &Status, now: i64) -> String {
    let mut out = format!(
        "NeroFS {}, running for {}\n",
        status.version,
        duration(status.uptime_seconds)
    );
    if status.datasets.is_empty() {
        out.push_str("\nNo dataset is configured yet: docs/OPERATIONS.md, section 4.\n");
    }
    for d in &status.datasets {
        dataset_text(&mut out, d, now);
    }
    if nobody_looks(status, now) {
        out.push_str(
            "\nThe server has stopped looking for full or failing disks, so other alerts may be missing or old.\n  \
             What to do: read the whole `nerofs status`. If no dataset says that nothing new can be created, and this message is still there after a minute, run: \
             sudo systemctl restart nerofs\n",
        );
    }
    out
}

fn dataset_text(out: &mut String, d: &DatasetStatus, now: i64) {
    let state = match d.state {
        DatasetState::Writable => "works",
        DatasetState::ReadOnly => "READ-ONLY: changes are refused",
        DatasetState::NotOpen => "NOT OPEN: it is not served, the other datasets are",
        DatasetState::Closed => "closed, the server is stopping",
        DatasetState::Unknown => "not known to this command; use the one of the server's version",
    };
    let space = d.space.map_or_else(
        || "not known right now; if this stays, the disk may not answer".to_owned(),
        |s| {
            format!(
                "{} free of {}",
                human(s.available_bytes),
                human(s.total_bytes)
            )
        },
    );
    let quotas = if d.quota_accounting { "on" } else { "off" };
    // Writing to a String cannot fail.
    let _ = write!(out, "\nDataset {}\n  State   {state}\n", d.name);
    if d.state != DatasetState::NotOpen {
        let _ = write!(out, "  Space   {space}\n  Quotas  {quotas}\n");
    }
    for p in &d.problems {
        let _ = writeln!(
            out,
            "  Problem: {}.\n  What to do: {}",
            p.message, p.next_step
        );
    }
    // The state and the problems above say these already, and with the reason.
    let said = [
        "dataset-closed",
        "dataset-read-only",
        "dataset-newer-format",
    ];
    for a in d.alerts.iter().filter(|a| !said.contains(&a.code.as_str())) {
        let word = match a.severity.as_str() {
            "notice" => "Note",
            "warning" => "Warning",
            _ => "Problem",
        };
        let age = duration(now.saturating_sub(a.since).max(0).unsigned_abs());
        let _ = writeln!(
            out,
            "  {word}: {} (for {age}).\n  What to do: {}",
            a.message, a.next_step
        );
    }
    // If it fails, the alert says why and what to do.
    let told = d.alerts.iter().any(|a| a.code == "key-copy-failed");
    if let Some(k) = d.key_copy.as_ref().filter(|_| !told) {
        let _ = writeln!(out, "  Keys    {}", k.message);
        if !k.next_step.is_empty() {
            let _ = writeln!(out, "  What to do: {}", k.next_step);
        }
    }
    if let Some(job) = &d.last_job {
        last_job_text(out, &d.name, job);
    }
}

fn last_job_text(out: &mut String, dataset: &str, job: &Job) {
    let what = doing(job.action);
    let wrong = job.result.as_ref().map_or(0, |r| r.differences_total);
    let _ = match (job.state, &job.error) {
        (JobState::Running, _) => writeln!(out, "  Running now: {what}"),
        (JobState::Failed, Some(e)) => writeln!(
            out,
            "  Last work: {what}. It failed: {}\n  What to do: {}",
            e.message, e.next_step
        ),
        (JobState::Done, _) if wrong > 0 => writeln!(
            out,
            "  Last work: {what}. {wrong} numbers are wrong.\n  \
             What to do: sudo nerofs quota repair {dataset}"
        ),
        (JobState::Done, _) => writeln!(out, "  Last work: {what}. Done."),
        _ => writeln!(out, "  Last work: {what}"),
    };
}

const fn doing(action: JobAction) -> &'static str {
    match action {
        JobAction::QuotaOn => "turning quotas on (writing waits meanwhile)",
        JobAction::QuotaRepair => "correcting the quota numbers (writing waits meanwhile)",
        JobAction::QuotaCheck => "checking the quota numbers",
        JobAction::QuotaOff => "turning quotas off",
        JobAction::SnapshotCreate => "taking a snapshot",
        JobAction::SnapshotDelete => "deleting a snapshot",
        JobAction::SnapshotKeep => "changing whether a snapshot is kept",
        JobAction::ChangesOk => "ending the alert about many changed files",
        JobAction::SnapshotRecover => "bringing back a file or folder from a snapshot",
        JobAction::AuditVerify => "checking the record of changes",
        JobAction::BackupImage => "making an image for a backup",
        JobAction::Unknown => "something this command does not know",
    }
}

/// The limits that hold, each with a `*` where it is the default of the configuration.
fn limits_in_force(q: &Quota) -> [String; 2] {
    let text = |own: Option<String>, default: Option<String>| {
        own.or_else(|| default.map(|d| format!("{d} *")))
            .unwrap_or_else(|| "none".to_owned())
    };
    let count = |n: Option<u64>| n.map(|n| n.to_string());
    [
        text(q.space_limit.map(human), q.space_default.map(human)),
        text(count(q.files_limit), count(q.files_default)),
    ]
}

fn quota_table(quotas: &[Quota]) -> String {
    let mut out = format!(
        "{:<17} {:>11} {:>11} {:>13} {:>13}\n",
        "", "space used", "limit", "files used", "limit"
    );
    for q in quotas {
        let [space, files] = limits_in_force(q);
        let _ = writeln!(
            out,
            "{:<17} {:>11} {space:>11} {:>13} {files:>13}",
            whose(q.subject),
            human(q.space_used),
            q.files_used,
        );
    }
    if quotas
        .iter()
        .any(|q| q.space_default.is_some() || q.files_default.is_some())
    {
        out.push_str(
            "* the default of this dataset, for whoever has no limit of their own ([dataset.default_limits])\n",
        );
    }
    out
}

/// The options of `quota set` that give the limits of `q`, exact to the byte.
fn as_options(q: &Quota, patch: &LimitsPatch) -> String {
    let mut out = match q.subject {
        Subject::Dataset => "--total".to_owned(),
        Subject::User(id) => format!("--user {id}"),
        Subject::Group(id) => format!("--group {id}"),
    };
    if patch.space_limit.is_some() {
        let limit = q
            .space_limit
            .map_or_else(|| "none".to_owned(), |b| format!("{}B", b.0));
        let _ = write!(out, " --space {limit}");
    }
    if patch.files_limit.is_some() {
        let limit = q
            .files_limit
            .map_or_else(|| "none".to_owned(), |n| n.to_string());
        let _ = write!(out, " --files {limit}");
    }
    out
}

fn change_text(dataset: &str, change: &QuotaChange, patch: &LimitsPatch) -> String {
    let mut out = String::from("Done. The limits are now:\n");
    out.push_str(&quota_table(&[change.after]));
    let q = &change.after;
    let space = q.space_limit.or(q.space_default);
    let files = q.files_limit.or(q.files_default);
    if space.is_some_and(|l| q.space_used > l) || files.is_some_and(|l| q.files_used > l) {
        out.push_str(
            "More than the limit is in use already. Nothing is deleted; only growing is refused.\n",
        );
    }
    let _ = writeln!(
        out,
        "To undo: sudo nerofs quota set {dataset} {}",
        as_options(&change.before, patch)
    );
    out
}

fn space_table(list: &SpaceList) -> String {
    let mut out = String::new();
    if list.spaces.is_empty() {
        out.push_str(
            "There are no spaces yet. To make one: sudo nerofs space create NAME --size SIZE\n",
        );
    } else {
        let _ = writeln!(
            out,
            "{:<20} {:>10} {:<6} {:>11} {:>11} {:>11} {:>11}",
            "", "number", "", "space used", "limit", "files used", "limit"
        );
    }
    for s in &list.spaces {
        let _ = writeln!(
            out,
            "{:<20} {:>10} {:<6} {:>11} {:>11} {:>11} {:>11}",
            clean(&s.name),
            s.id,
            if s.open { "open" } else { "closed" },
            human(s.space_used),
            human(s.space_limit),
            s.files_used,
            s.files_limit,
        );
    }
    let _ = writeln!(
        out,
        "{} of {} spaces, with limits of {} together; {} are allowed, and {} for one.",
        list.spaces.len(),
        list.max_spaces,
        human(list.promised),
        human(list.max_total),
        human(list.max_space),
    );
    out
}

fn space_output(action: &Action, done: Reply<SpaceChange>) -> Output {
    Output::new(done.all, space_text(action, &done.known), false)
}

fn space_text(action: &Action, change: &SpaceChange) -> String {
    let space = &change.space;
    let (name, id) = (clean(&space.name), space.id);
    let limit = human(space.space_limit);
    match action {
        Action::SpaceCreate(_) => {
            let head = if change.changed {
                format!("Space {name} is ready, with a limit of {limit}.")
            } else {
                format!("Space {name} was there already, with this limit.")
            };
            let export = space.export.as_deref().unwrap_or_default();
            format!(
                "{head}\nIts number is {id}, and its NFS export is /{}. To end the access: sudo nerofs space close \
                 {name}\n",
                clean(export)
            )
        }
        Action::SpaceLimit(..) => {
            let more = if space.space_used > space.space_limit {
                "More than that is in use already. Nothing is deleted; only growing is refused.\n"
            } else {
                ""
            };
            format!("The limit of space {name} ({id}) is {limit}.\n{more}")
        }
        Action::SpaceAccess(true, ..) => format!("Space {name} ({id}) is open.\n"),
        _ => format!(
            "Space {name} ({id}) is closed and keeps its files. To open it again: sudo nerofs space open {name} --id \
             {id}\n"
        ),
    }
}

fn job_text(dataset: &str, job: &Job) -> String {
    let result = job.result.clone().unwrap_or_default();
    match job.action {
        JobAction::QuotaOn if result.changed => format!(
            "Quotas are on for dataset {dataset}. Nothing is limited yet.\n\
             See who uses what: sudo nerofs quota list {dataset}\n"
        ),
        JobAction::QuotaOn => format!("Quotas are already on for dataset {dataset}.\n"),
        JobAction::QuotaOff if result.changed => {
            format!("Quotas are off for dataset {dataset}. Nothing is counted any more.\n")
        }
        JobAction::QuotaOff => format!("Quotas are already off for dataset {dataset}.\n"),
        JobAction::QuotaRepair => format!("Counted again. The numbers of {dataset} are correct.\n"),
        // These have their own text.
        JobAction::SnapshotCreate
        | JobAction::SnapshotDelete
        | JobAction::SnapshotKeep
        | JobAction::SnapshotRecover
        | JobAction::ChangesOk
        | JobAction::AuditVerify
        | JobAction::BackupImage
        | JobAction::Unknown => "Done.\n".to_owned(),
        JobAction::QuotaCheck if result.differences_total == 0 => {
            format!("The numbers of dataset {dataset} are correct.\n")
        }
        JobAction::QuotaCheck => {
            let mut out = format!(
                "{} numbers of dataset {dataset} are wrong:\n",
                result.differences_total
            );
            let text = |u: Option<Usage>| {
                u.map_or_else(
                    || "nothing".to_owned(),
                    |u| format!("{} bytes in {} files", u.space.0, u.files),
                )
            };
            for d in &result.differences {
                let _ = writeln!(
                    out,
                    "  {}: noted {}, counted {}",
                    whose(d.subject),
                    text(d.stored),
                    text(d.counted)
                );
            }
            let _ = writeln!(out, "To correct them: sudo nerofs quota repair {dataset}");
            out
        }
    }
}

/// `2026-12-24 15:04`, in `zone`.
fn local(secs: i64, zone: &TimeZone) -> String {
    jiff::Timestamp::from_second(secs).map_or_else(
        |_| "at an unknown time".to_owned(),
        |t| {
            t.to_zoned_datetime(zone.clone())
                .strftime("%Y-%m-%d %H:%M")
                .to_string()
        },
    )
}

/// Unused data is not collected.
const NOTHING_COMES_BACK: &str = "Deleting snapshots or files frees no room for files now, because gc_interval_secs = 0. After restoring a \
    backup that is right until you have checked your files.\n";

const fn by(origin: SnapshotOrigin) -> &'static str {
    match origin {
        SnapshotOrigin::Manual => "by hand",
        SnapshotOrigin::Schedule => "by schedule",
        SnapshotOrigin::Alarm => "by an alarm",
        SnapshotOrigin::Backup => "by a backup",
        SnapshotOrigin::BeforeRestore => "before a restore",
        SnapshotOrigin::Unknown => "otherwise",
    }
}

fn snapshots_text(dataset: &str, list: &SnapshotList, zone: &TimeZone) -> String {
    let mut out = format!(
        "Dataset {dataset} has {} of at most {} snapshots.\n",
        list.snapshots.len(),
        list.most
    );
    if !list.collects {
        out.push_str(NOTHING_COMES_BACK);
    }
    match &list.schedule {
        None => out.push_str("None is taken by schedule.\n"),
        Some(plan) => plan_text(&mut out, plan, zone),
    }
    // With a full list the problem says it already.
    let told = list.schedule.as_ref().is_some_and(|s| s.problem.is_some());
    if !told || u64::try_from(list.snapshots.len()).is_ok_and(|n| n < list.most) {
        out.push_str(&nearly_full(dataset, list));
    }
    if list.snapshots.is_empty() {
        return out;
    }
    let width = list
        .snapshots
        .iter()
        .map(|s| s.name.chars().count())
        .max()
        .unwrap_or(0);
    // Writing to a String cannot fail.
    out.push_str(
        "\nTimes are those of this machine; the ones in names that begin with auto- are UTC.\n",
    );
    let _ = writeln!(out, "{:<18}{:<18}Name", "Taken", "How");
    for s in &list.snapshots {
        let note = match s.held_until {
            Some(until) => format!("  has a hold until {}", local(until, zone)),
            None if s.kept => "  is kept until you delete it".to_owned(),
            None if s.goes => "  is not needed any more and goes by itself".to_owned(),
            None => String::new(),
        };
        let line = format!(
            "{:<18}{:<18}{:<width$}{note}",
            local(s.taken_at, zone),
            by(s.taken_by),
            s.name
        );
        let _ = writeln!(out, "{}", line.trim_end());
    }
    out
}

fn plan_text(out: &mut String, plan: &SnapshotPlan, zone: &TimeZone) {
    let kept: Vec<String> = [
        (plan.hourly, "hours"),
        (plan.daily, "days"),
        (plan.weekly, "weeks"),
        (plan.monthly, "months"),
    ]
    .iter()
    .filter(|(n, _)| *n > 0)
    .map(|(n, what)| format!("{n} {what}"))
    .collect();
    // Writing to a String cannot fail.
    let _ = writeln!(
        out,
        "By schedule: the last snapshot of each of {}.",
        kept.join(", ")
    );
    if !plan.expires {
        out.push_str("Old ones stay, because of expire = false or gc_interval_secs = 0.\n");
    }
    if let Some(next) = plan.next_not_before {
        let _ = writeln!(
            out,
            "The next one: not before {}, and only if something has changed.",
            local(next, zone)
        );
    }
    let _ = match plan.last_success {
        Some(at) => writeln!(out, "The schedule was last in order {}.", local(at, zone)),
        None => writeln!(
            out,
            "The schedule has not done all its work since the server started."
        ),
    };
    if let Some(p) = &plan.problem {
        let _ = writeln!(
            out,
            "Problem: {}.\n  What to do: {}",
            p.message, p.next_step
        );
    }
}

/// The setting is not known.
const UNREAD: &str = "unread";

fn neronet_text(state: &NeroNetAlerts, now: i64) -> String {
    let ago = |at: i64| duration(now.saturating_sub(at).max(0).unsigned_abs());
    let mut out = String::new();
    if !state.enabled {
        let _ = match (&state.problem, state.taken_at) {
            (Some(p), _) if p.code == UNREAD => writeln!(
                out,
                "Alerts do not go to NeroNet now: {}.\n  What to do: {}",
                p.message, p.next_step
            ),
            (Some(p), _) => writeln!(
                out,
                "Alerts do not go to NeroNet. It could not be told yet: {}.\nThe server keeps trying. Until \
                 then NeroNet may say that this server does not answer.",
                p.message
            ),
            (None, Some(_)) => writeln!(
                out,
                "Alerts do not go to NeroNet, and it was told that no more come."
            ),
            (None, None) => writeln!(out, "Alerts do not go to NeroNet."),
        };
        let _ = writeln!(out, "To turn it on: sudo nerofs alerts neronet on");
        return out;
    }
    let _ = match (&state.problem, state.taken_at) {
        (Some(p), at) => {
            let last = at.map_or_else(
                || "It has not taken a list yet.".to_owned(),
                |at| format!("It took the last list {} ago.", ago(at)),
            );
            writeln!(
                out,
                "Alerts are to go to NeroNet, but the last try failed: {}. {last}\n  What to do: {}",
                p.message, p.next_step
            )
        }
        (None, Some(at)) => writeln!(
            out,
            "Alerts go to NeroNet. It took the last list {} ago.",
            ago(at)
        ),
        (None, None) => writeln!(
            out,
            "Alerts are to go to NeroNet. Nothing was sent yet; look again in a minute."
        ),
    };
    if let Some(socket) = &state.socket {
        let _ = writeln!(out, "Its socket: {socket}");
    }
    if let Some(old) = &state.leaving {
        let _ = writeln!(
            out,
            "The node of before, at {old}, could not be told yet that no more alerts come. The server keeps \
             trying. Until then it may say that this server does not answer."
        );
    }
    let _ = writeln!(
        out,
        "NeroNet gets no names. This is what it shows instead:\n  {}  this server",
        state.server.as_deref().unwrap_or("?")
    );
    for d in &state.datasets {
        let _ = writeln!(out, "  {}  dataset {}", d.id, d.name);
    }
    let _ = writeln!(
        out,
        "If NeroNet hears nothing for 5 minutes, it says that this server does not answer. After you or the \
         backup stopped the server in order, it waits 2 hours.\nTo turn it off: sudo nerofs alerts neronet off"
    );
    out
}

/// Seconds since 1970.
fn now() -> i64 {
    let now = SystemTime::now().duration_since(UNIX_EPOCH);
    now.map_or(0, |d| i64::try_from(d.as_secs()).unwrap_or(i64::MAX))
}

/// Asks before writers have to wait. `Err` if nobody can be asked.
fn agreed(dataset: &str) -> Result<bool, Failure> {
    ask(
        "this counts every file, and writing to the dataset waits until it is done",
        &format!(
            "This counts every file of dataset {dataset}. Until it is done, everybody who writes to it \
             waits; with many clients writing, reading and other datasets can wait too.\n\
             No data changes."
        ),
    )
}

/// Asks for a yes. `Err` with `short` if nobody can be asked.
fn ask(short: &str, long: &str) -> Result<bool, Failure> {
    if !io::stdin().is_terminal() {
        return Err(Failure::new(
            EXIT_USAGE,
            "not_confirmed",
            short,
            "Add --yes if that is fine.",
        ));
    }
    eprint!("{long} Start now? [y/N] ");
    let _ = io::stderr().flush();
    let mut answer = String::new();
    let read = io::stdin().read_line(&mut answer);
    Ok(read.is_ok() && matches!(answer.trim(), "y" | "Y" | "yes"))
}

/// What to print, and the exit status.
struct Output {
    text: String,
    json: Value,
    exit: u8,
}

impl Output {
    fn new(json: Value, text: String, problem: bool) -> Self {
        Self {
            text,
            json,
            exit: if problem { EXIT_PROBLEM } else { 0 },
        }
    }
}

async fn run(invocation: &Invocation) -> Result<Output, Failure> {
    let client = Client {
        socket: invocation.socket.clone(),
    };
    match &invocation.action {
        Action::Status(only) => {
            let Reply {
                known: mut status,
                mut all,
            } = client.get::<Status>("/v1/status").await?;
            if let Some(name) = only {
                status.datasets.retain(|d| d.name == *name);
                if let Some(datasets) = all["datasets"].as_array_mut() {
                    datasets.retain(|d| d["name"] == name.as_str());
                }
                if status.datasets.is_empty() {
                    return Err(Failure::new(
                        EXIT_FAILURE,
                        "no_such_dataset",
                        "this server has no dataset with that name",
                        "`nerofs status` lists them.",
                    ));
                }
            }
            let now = now();
            Ok(Output::new(
                all,
                status_text(&status, now),
                needs_somebody(&status, now),
            ))
        }
        Action::QuotaList(dataset) => {
            let (mut known, mut all, mut next) = (Vec::new(), Vec::new(), None::<Subject>);
            loop {
                let after = next.map_or_else(String::new, |s| format!("?after={s}"));
                let mut page: Reply<QuotaPage> = client
                    .get(&format!("/v1/datasets/{dataset}/quotas{after}"))
                    .await?;
                known.extend(page.known.quotas);
                if let Some(quotas) = page.all["quotas"].as_array_mut() {
                    all.append(quotas);
                }
                next = page.known.next;
                if next.is_none() {
                    break;
                }
            }
            let all = json!({"quotas": all, "next": null});
            Ok(Output::new(all, quota_table(&known), false))
        }
        Action::QuotaShow(dataset, subject) => {
            let quota: Reply<Quota> = client
                .get(&format!("/v1/datasets/{dataset}/quotas/{subject}"))
                .await?;
            Ok(Output::new(quota.all, quota_table(&[quota.known]), false))
        }
        Action::QuotaSet(dataset, subject, patch) => {
            let path = format!("/v1/datasets/{dataset}/quotas/{subject}");
            let change: Reply<QuotaChange> = client.call(Method::PATCH, &path, Some(patch)).await?;
            let text = change_text(dataset, &change.known, patch);
            Ok(Output::new(change.all, text, false))
        }
        Action::NeroNet(setting) => {
            let path = "/v1/alerts/neronet";
            let state: Reply<NeroNetAlerts> = match setting {
                None => client.get(path).await?,
                Some(setting) => client.call(Method::PUT, path, Some(setting)).await?,
            };
            let text = neronet_text(&state.known, now());
            let problem = state
                .known
                .problem
                .as_ref()
                .is_some_and(|p| state.known.enabled || p.code == UNREAD);
            Ok(Output::new(state.all, text, problem))
        }
        Action::SpaceList => {
            let list: Reply<SpaceList> = client.get("/v1/spaces").await?;
            Ok(Output::new(list.all, space_table(&list.known), false))
        }
        action @ Action::SpaceCreate(wanted) => {
            let done = client
                .call(Method::POST, "/v1/spaces", Some(wanted))
                .await?;
            Ok(space_output(action, done))
        }
        action @ Action::SpaceLimit(name, wanted) => {
            let path = format!("/v1/spaces/{name}");
            let done = client.call(Method::PATCH, &path, Some(wanted)).await?;
            Ok(space_output(action, done))
        }
        action @ Action::SpaceAccess(open, name, which) => {
            let verb = if *open { "open" } else { "close" };
            let path = format!("/v1/spaces/{name}/{verb}");
            let done = client.call(Method::POST, &path, Some(which)).await?;
            Ok(space_output(action, done))
        }
        Action::ImageMake(dataset) => make_image(&client, dataset, invocation).await,
        Action::ImageRelease(dataset, id) => {
            let path = format!("/v1/datasets/{dataset}/backup-image/{id}");
            let job: Reply<Job> = client.call(Method::DELETE, &path, None::<&()>).await?;
            let Reply { known, all } = finished(&client, dataset, job, invocation).await?;
            let text = if known.result.is_some_and(|r| r.changed) {
                format!("The backup image of dataset {dataset} is removed.\n")
            } else {
                format!("Dataset {dataset} has no backup image any more.\n")
            };
            Ok(Output::new(all, text, false))
        }
        Action::SnapshotList(dataset) => {
            let list = snapshots(&client, dataset).await?;
            let text = snapshots_text(dataset, &list.known, &TimeZone::system());
            let problem = list.known.schedule.is_some_and(|s| s.problem.is_some());
            Ok(Output::new(list.all, text, problem))
        }
        Action::SnapshotCreate(dataset, name) => {
            create_snapshot(&client, dataset, name, invocation).await
        }
        Action::SnapshotDelete(dataset, name, confirm) => {
            delete_snapshot(&client, dataset, name, confirm.as_deref(), invocation).await
        }
        Action::SnapshotKeep(dataset, name, keep) => {
            keep_snapshot(&client, dataset, name, *keep, invocation).await
        }
        Action::ChangesOk(dataset, keep) => changes_ok(&client, dataset, *keep, invocation).await,
        Action::SnapshotVersions(dataset, path) => versions(&client, dataset, path).await,
        Action::SnapshotFiles(dataset, name, folder) => files(&client, dataset, name, folder).await,
        Action::SnapshotRecover(dataset, name, path, to) => {
            recover(&client, dataset, name, path, to.as_deref(), invocation).await
        }
        Action::AuditList(dataset, search) => audit_list(&client, dataset, search).await,
        Action::AuditVerify(dataset, head) => {
            audit_verify(&client, dataset, head.clone(), invocation).await
        }
        Action::QuotaJob(dataset, action) => quota_job(&client, dataset, *action, invocation).await,
        Action::ScrubStatus(only) => scrub_status(&client, only.as_deref()).await,
        Action::ScrubStart(dataset, start) => {
            let path = format!("/v1/datasets/{dataset}/scrub");
            if start.s3_full && !invocation.yes {
                let now = client.get::<Scrub>(&path).await?.known;
                // Without a store the server says so.
                if let Some(bytes) = now.s3_bytes {
                    let size = human(bytes);
                    let long = format!(
                        "This reads the whole copy of dataset {dataset} in the S3 store: {size}. The store may \
                         charge for the data it sends."
                    );
                    if !ask(
                        &format!("this reads {size} from the S3 store, which may charge for it"),
                        &long,
                    )? {
                        return Err(Failure::new(
                            EXIT_FAILURE,
                            "not_confirmed",
                            "nothing was started",
                            "Without --s3-full only the size and the end of each object are read.",
                        ));
                    }
                }
            }
            let path = format!("{path}/start");
            let reply: Reply<Scrub> = client.call(Method::POST, &path, Some(start)).await?;
            let text = format!(
                "The check of dataset {dataset} runs in the background. See how it goes: sudo nerofs scrub \
                 status {dataset}\n"
            );
            Ok(Output::new(reply.all, text, false))
        }
        Action::ScrubStop(dataset) => {
            let path = format!("/v1/datasets/{dataset}/scrub/stop");
            let reply: Reply<Scrub> = client.call(Method::POST, &path, None::<&()>).await?;
            let again = if reply.known.enabled {
                "It goes on by itself in a day or after a restart, from where it was. Sooner"
            } else {
                "To go on"
            };
            let mut text = format!(
                "The check of dataset {dataset} is stopped. {again}: sudo nerofs scrub start {dataset}\n"
            );
            if reply.known.s3_bytes.is_some() {
                text.push_str("A full read of S3 begun with --s3-full goes on only when you ask for it again, or \
                               when remote_full_interval_days is set.\n");
            }
            Ok(Output::new(reply.all, text, false))
        }
    }
}

/// The check of `only`, or of every dataset that is open.
async fn scrub_status(client: &Client, only: Option<&str>) -> Result<Output, Failure> {
    let names = match only {
        Some(name) => vec![name.to_owned()],
        None => {
            let status = client.get::<Status>("/v1/status").await?.known;
            let open = status.datasets.into_iter();
            open.filter(|d| d.state != DatasetState::NotOpen)
                .map(|d| d.name)
                .collect()
        }
    };
    let now = now();
    let (mut all, mut text, mut problem) = (serde_json::Map::new(), String::new(), false);
    for name in names {
        let reply: Reply<Scrub> = client.get(&format!("/v1/datasets/{name}/scrub")).await?;
        problem |=
            reply.known.damaged > 0 || reply.known.damage_incomplete || reply.known.disk_silent;
        scrub_text(&mut text, &name, &reply.known, now);
        all.insert(name, reply.all);
    }
    if text.is_empty() {
        text.push_str("No dataset is open: sudo nerofs status\n");
    }
    Ok(Output::new(json!({ "datasets": all }), text, problem))
}

fn scrub_text(out: &mut String, dataset: &str, s: &Scrub, now: i64) {
    let days = |n: u32| {
        if n == 1 {
            "every day".to_owned()
        } else {
            format!("every {n} days")
        }
    };
    let state = match s.activity {
        ScrubActivity::Running => "running".to_owned(),
        ScrubActivity::Idle => "nothing to do now".to_owned(),
        ScrubActivity::Stopped => format!(
            "stopped; it goes on in {}, or with: sudo nerofs scrub start {dataset}",
            duration(s.resumes_in_seconds.unwrap_or(0))
        ),
        ScrubActivity::Off => {
            format!("off in the configuration. To check once: sudo nerofs scrub start {dataset}")
        }
        ScrubActivity::ReadOnly => {
            format!("ended, because the dataset is read-only: sudo nerofs status {dataset}")
        }
        ScrubActivity::Unknown => {
            "not known to this command; use the one of the server's version".to_owned()
        }
    };
    let _ = write!(out, "\nDataset {dataset}\n  Check   {state}\n");
    if s.enabled {
        let _ = writeln!(
            out,
            "  Plan    everything {}, at most {} MiB per second",
            days(s.interval_days),
            s.max_mib_per_second
        );
    }
    for c in &s.checks {
        let _ = writeln!(
            out,
            "  {:<32} {}",
            part(&c.part),
            check_text(c, s.activity, now)
        );
    }
    if !s.contents_checked {
        out.push_str(
            "  The contents of the files are not checked: plain files have no checksum to compare with.\n",
        );
    }
    if s.damaged > 0 {
        let _ = writeln!(
            out,
            "  Problem: damaged and not repaired: {}.\n  What to do: read docs/OPERATIONS.md, section \
             5.10. The server's log names the parts: journalctl -u nerofs --grep 'scrub finding'",
            s.damaged
        );
    }
    if s.damage_incomplete {
        out.push_str(
            "  Problem: more is damaged than the server can note.\n  What to do: look at the disks first; so \
             much damage points at a disk, its cable or the memory.\n",
        );
    }
    if s.disk_silent {
        out.push_str(
            "  Problem: the disk of data_dir answers no read.\n  What to do: check the disk and its cable; dmesg \
             shows the errors.\n",
        );
    }
    if s.unclear > 0 {
        let _ = writeln!(
            out,
            "  Note: not judged: {}, because reads failed or gave different answers. If this \
             comes again, check the disk, its cable and the memory.",
            s.unclear
        );
    }
    if s.late {
        out.push_str(
            "  Warning: a part was not checked completely for two intervals.\n  What to do: raise \
             max_mib_per_second or interval_days in [dataset.scrub], or look why the check does not get on: \
             journalctl -u nerofs\n",
        );
    }
    if let Some(at) = s.last_repaired_at {
        let _ = writeln!(out, "  Something was last repaired {} ago.", ago(at, now));
    }
}

fn part(code: &str) -> &str {
    match code {
        "data" => "Stored data",
        "s3" => "S3 copy, size and end of objects",
        "s3_full" => "S3 copy, everything",
        "file_lists" => "Which data belongs to which file",
        "journal" => "Journal",
        "metadata" => "Metadata",
        "name_index" => "Index of names",
        // From a newer server.
        other => other,
    }
}

fn ago(at: i64, now: i64) -> String {
    duration(now.saturating_sub(at).max(0).unsigned_abs())
}

fn check_text(c: &ScrubCheck, activity: ScrubActivity, now: i64) -> String {
    let result = match c.result {
        Some(ScrubResult::Intact) => "intact",
        Some(ScrubResult::Damaged) => "DAMAGE FOUND",
        Some(ScrubResult::Repaired) => "damage found and repaired",
        Some(ScrubResult::Unclear) => {
            "no damage found, but not everything could be read from the disk itself"
        }
        Some(ScrubResult::NotCheckable) => "cannot be checked",
        Some(ScrubResult::Unknown) => "see the server's log",
        None => return "not checked yet".to_owned(),
    };
    match (c.running, c.started_at, c.completed_at) {
        (true, Some(began), _) => {
            let so_far = match c.result {
                Some(ScrubResult::Damaged | ScrubResult::Repaired) => result,
                _ => "nothing found so far",
            };
            let begun = ago(began, now);
            if activity == ScrubActivity::Running {
                format!("running for {begun}, {so_far}")
            } else {
                format!("not finished, begun {begun} ago, {so_far}")
            }
        }
        (_, _, Some(ended)) if c.result != Some(ScrubResult::NotCheckable) => {
            format!("{result}, {} ago", ago(ended, now))
        }
        _ => result.to_owned(),
    }
}

async fn quota_job(
    client: &Client,
    dataset: &str,
    action: JobAction,
    invocation: &Invocation,
) -> Result<Output, Failure> {
    let waits = matches!(action, JobAction::QuotaOn | JobAction::QuotaRepair);
    if waits && !invocation.yes {
        // Do not ask for something that would do nothing or be refused.
        let status = client.get::<Status>("/v1/status").await?.known;
        let now = status.datasets.iter().find(|d| d.name == dataset);
        let useful = now.is_some_and(|d| d.quota_accounting == (action == JobAction::QuotaRepair));
        if useful && !agreed(dataset)? {
            return Err(Failure::new(
                EXIT_FAILURE,
                "not_confirmed",
                "nothing was changed",
                "Run the command again when it suits you.",
            ));
        }
    }
    let base = format!("/v1/datasets/{dataset}");
    let on = matches!(action, JobAction::QuotaOn);
    let job: Reply<Job> = match action {
        JobAction::SnapshotCreate
        | JobAction::SnapshotDelete
        | JobAction::SnapshotKeep
        | JobAction::SnapshotRecover
        | JobAction::ChangesOk
        | JobAction::AuditVerify
        | JobAction::BackupImage
        | JobAction::Unknown => {
            return Err(Failure::new(
                EXIT_FAILURE,
                "internal",
                "there is no such command",
                "Report this as a bug.",
            ));
        }
        JobAction::QuotaOn | JobAction::QuotaOff => {
            let body = QuotaAccounting { enabled: on };
            let path = format!("{base}/quota-accounting");
            client.call(Method::PUT, &path, Some(&body)).await?
        }
        JobAction::QuotaRepair => {
            let path = format!("{base}/quota-repair");
            client.call(Method::POST, &path, None::<&()>).await?
        }
        JobAction::QuotaCheck => {
            let path = format!("{base}/quota-check");
            client.call(Method::POST, &path, None::<&()>).await?
        }
    };
    let Reply { known: job, all } = finished(client, dataset, job, invocation).await?;
    let wrong = job.result.as_ref().is_some_and(|r| r.differences_total > 0);
    Ok(Output::new(all, job_text(dataset, &job), wrong))
}

/// Waits for a job. One that failed is an error.
async fn finished(
    client: &Client,
    dataset: &str,
    job: Reply<Job>,
    invocation: &Invocation,
) -> Result<Reply<Job>, Failure> {
    let mut job = client.wait(dataset, job, invocation.json).await?;
    match job.known.error.take() {
        None => Ok(job),
        Some(error) => Err(Failure {
            exit: EXIT_FAILURE,
            error,
        }),
    }
}

async fn snapshots(client: &Client, dataset: &str) -> Result<Reply<SnapshotList>, Failure> {
    client
        .get(&format!("/v1/datasets/{dataset}/snapshots"))
        .await
}

async fn make_image(
    client: &Client,
    dataset: &str,
    invocation: &Invocation,
) -> Result<Output, Failure> {
    let path = format!("/v1/datasets/{dataset}/backup-image");
    let job = client.call(Method::POST, &path, None::<&()>).await?;
    let job = finished(client, dataset, job, invocation).await?;
    let Some(image) = job.known.result.and_then(|r| r.image) else {
        return Err(Failure::new(
            EXIT_FAILURE,
            "not_understood",
            "the server did not say what it made",
            "Use the `nerofs` of the same version as the server.",
        ));
    };
    let id = clean(&image.id);
    let mut text = format!(
        "Backup image {id} of dataset {dataset} is made:\n  metadata  {}\n  journal   {}\n  data      {}\n\
         It is on the same disks, so it is no backup. When the backup has read it:\n  \
         sudo nerofs backup-image release {dataset} {id}\n",
        clean(&image.metadata_dir),
        clean(&image.journal_dir),
        clean(&image.data_dir),
    );
    if image.damaged_chunks > 0 || image.damaged_files > 0 {
        let _ = writeln!(
            text,
            "Something in this dataset is damaged, and so in the image: {} pieces of file data and the lists of {} files. \
             Keep the older backups.",
            image.damaged_chunks, image.damaged_files
        );
    }
    Ok(Output::new(job.all, text, false))
}

async fn create_snapshot(
    client: &Client,
    dataset: &str,
    name: &str,
    invocation: &Invocation,
) -> Result<Output, Failure> {
    let path = format!("/v1/datasets/{dataset}/snapshots");
    let body = SnapshotCreate {
        name: name.to_owned(),
    };
    let job = client.call(Method::POST, &path, Some(&body)).await?;
    let job = finished(client, dataset, job, invocation).await?;
    let mut text = format!(
        "Snapshot {name} of dataset {dataset} is taken. It stays until you delete it:\n  \
         sudo nerofs snapshot delete {dataset} {name}\n\
         Until then the files that you delete or change keep taking up space. It is on the same disks, so it is no \
         backup. One file or folder comes back with:\n  sudo nerofs snapshot recover {dataset} {name} PATH\n"
    );
    // The snapshot is there, so a list that does not come is no failure.
    if !invocation.json
        && let Ok(list) = snapshots(client, dataset).await
    {
        text.push_str(&nearly_full(dataset, &list.known));
    }
    Ok(Output::new(job.all, text, false))
}

/// A warning, or nothing.
fn nearly_full(dataset: &str, list: &SnapshotList) -> String {
    let (n, most) = (
        list.snapshots.len(),
        usize::try_from(list.most).unwrap_or(usize::MAX),
    );
    if n.saturating_add(FEW_SNAPSHOTS_LEFT) < most {
        return String::new();
    }
    format!(
        "Warning: dataset {dataset} has {n} snapshots and can have {most}. With no place left none can be taken, also \
         not by schedule.\n  What to do: delete those that nobody needs.\n"
    )
}

async fn delete_snapshot(
    client: &Client,
    dataset: &str,
    name: &str,
    confirm: Option<&str>,
    invocation: &Invocation,
) -> Result<Output, Failure> {
    let list = snapshots(client, dataset).await?.known;
    let found = named(&list, dataset, name)?;
    let zone = TimeZone::system();
    // The server would refuse it, but only after the question.
    if let Some(until) = found.held_until {
        return Err(Failure::new(
            EXIT_FAILURE,
            "held",
            format!(
                "this snapshot has a hold and cannot be deleted before {}",
                local(until, &zone)
            ),
            "This command cannot end a hold.",
        ));
    }
    let typed = match confirm {
        Some(typed) => typed.to_owned(),
        None => {
            let mut scheduled = list.snapshots.iter().rev();
            let newest = scheduled.find(|s| s.taken_by == SnapshotOrigin::Schedule);
            let again = list.schedule.is_some() && newest.is_some_and(|s| s.id == found.id);
            ask_for_name(dataset, found, again, list.collects, &zone)?
        }
    };
    if typed != name {
        return Err(Failure::new(
            EXIT_FAILURE,
            "not_confirmed",
            "that is not the name of the snapshot; nothing was deleted",
            "Run the command again if you want to delete it.",
        ));
    }
    let path = format!("/v1/datasets/{dataset}/snapshots/{}", found.id);
    let body = SnapshotDelete {
        confirm: format!("{dataset}@{typed}"),
    };
    let job = client.call(Method::DELETE, &path, Some(&body)).await?;
    let job = finished(client, dataset, job, invocation).await?;
    let mut text = format!("Snapshot {name} of dataset {dataset} is deleted.\n");
    text.push_str(if list.collects {
        "The room that only it held comes back by itself: for files usually in an hour or two. Wait for that before \
         you delete more. On the disk of metadata_dir NeroFS uses it again within minutes, but df shows it only after a restart of the \
         server.\n"
    } else {
        NOTHING_COMES_BACK
    });
    Ok(Output::new(job.all, text, false))
}

async fn keep_snapshot(
    client: &Client,
    dataset: &str,
    name: &str,
    keep: bool,
    invocation: &Invocation,
) -> Result<Output, Failure> {
    let list = snapshots(client, dataset).await?.known;
    let found = named(&list, dataset, name)?;
    let path = format!("/v1/datasets/{dataset}/snapshots/{}/keep", found.id);
    let job = client
        .call(Method::POST, &path, Some(&SnapshotKeep { keep }))
        .await?;
    let job = finished(client, dataset, job, invocation).await?;
    let mut text = if found.taken_by != SnapshotOrigin::Schedule {
        format!(
            "Nothing to change: the schedule did not take snapshot {name} of dataset {dataset}, so it stays until you \
             delete it.\n"
        )
    } else if keep {
        format!(
            "Snapshot {name} of dataset {dataset} is kept until you delete it. Until then the files that you delete or \
             change keep taking up space.\nTo give it back to the schedule: sudo nerofs snapshot release {dataset} {name}\n"
        )
    } else {
        format!(
            "Snapshot {name} of dataset {dataset} belongs to the schedule again, which removes it when it is not needed. \
             That can be soon.\n"
        )
    };
    if keep {
        text.push_str(&nearly_full(dataset, &list));
    }
    Ok(Output::new(job.all, text, false))
}

async fn changes_ok(
    client: &Client,
    dataset: &str,
    keep: bool,
    invocation: &Invocation,
) -> Result<Output, Failure> {
    let path = format!("/v1/datasets/{dataset}/changes-ok");
    let body = ChangesOk { keep };
    let job = client.call(Method::POST, &path, Some(&body)).await?;
    let job = finished(client, dataset, job, invocation).await?;
    let result = job.known.result.clone().unwrap_or_default();
    Ok(Output::new(
        job.all,
        changes_ok_text(dataset, &result),
        false,
    ))
}

fn changes_ok_text(dataset: &str, result: &JobResult) -> String {
    if !result.changed {
        return format!(
            "Nothing to end: dataset {dataset} has no alert about many changed files.\n"
        );
    }
    let mut text = format!(
        "The alert about many changed files on dataset {dataset} is over; `nerofs status` stops showing it within a \
         minute. Counting begins anew.\n"
    );
    for s in &result.snapshots {
        let name = &s.name;
        let _ = if s.taken_by != SnapshotOrigin::Schedule {
            writeln!(
                text,
                "Snapshot {name} stays until you delete it: sudo nerofs snapshot delete {dataset} {name}"
            )
        } else if s.kept {
            writeln!(
                text,
                "Snapshot {name} stays kept. To give it to the schedule: sudo nerofs snapshot release {dataset} {name}"
            )
        } else {
            writeln!(
                text,
                "Snapshot {name} belongs to the schedule again, which removes it when it is not needed."
            )
        };
    }
    text
}

fn named<'a>(list: &'a SnapshotList, dataset: &str, name: &str) -> Result<&'a Snapshot, Failure> {
    let mut all = list.snapshots.iter();
    all.find(|s| s.name == name).ok_or_else(|| {
        Failure::new(
            EXIT_FAILURE,
            "no_such_snapshot",
            format!("dataset {dataset} has no snapshot with that name"),
            format!("Look for the exact name: sudo nerofs snapshot list {dataset}"),
        )
    })
}

/// What somebody typed as a path, for a request.
fn typed_path(text: &str) -> Result<String, Failure> {
    let encoded: Vec<_> = text
        .split('/')
        .map(|n| path::encode_name(n.as_bytes()))
        .collect();
    let names = path::decode(&encoded.join("/")).map_err(|e| {
        Failure::new(
            EXIT_USAGE,
            "bad_path",
            e.to_string(),
            "Give the path from the top of the dataset, for example /photos/2026.",
        )
    })?;
    Ok(path::encode(&names))
}

/// A path of an answer, for people.
fn shown_path(encoded: &str) -> String {
    let parts = encoded.split('/').map(|part| {
        path::decode_name(part).map_or_else(
            |_| part.to_owned(),
            |name| String::from_utf8_lossy(&name).into_owned(),
        )
    });
    one_line(&parts.collect::<Vec<_>>().join("/"))
}

/// `text` as one word for a shell.
fn quoted(text: &str) -> String {
    let plain = |b: u8| b.is_ascii_alphanumeric() || b"/-_.".contains(&b);
    if text.bytes().all(plain) && !text.is_empty() {
        text.to_owned()
    } else {
        format!("'{}'", text.replace('\'', "'\\''"))
    }
}

fn amount(kind: FileKind, size: Bytes) -> String {
    match kind {
        FileKind::File => human(size),
        FileKind::Folder if size.0 == 1 => "1 entry".to_owned(),
        FileKind::Folder => format!("{} entries", size.0),
        FileKind::Link => "link".to_owned(),
        FileKind::Other => "special".to_owned(),
    }
}

async fn versions(client: &Client, dataset: &str, typed: &str) -> Result<Output, Failure> {
    let path = typed_path(typed)?;
    let list: Reply<VersionList> = client
        .get(&format!("/v1/datasets/{dataset}/versions?path={path}"))
        .await?;
    let text = versions_text(dataset, &path, &list.known, &TimeZone::system());
    Ok(Output::new(list.all, text, false))
}

/// `path` is that of the request.
fn versions_text(dataset: &str, path: &str, list: &VersionList, zone: &TimeZone) -> String {
    // What cannot be shown as it is cannot be typed either.
    let plain = path::decode(path).ok().and_then(|names| {
        let text = String::from_utf8(names.join(&b'/')).ok()?;
        (clean(&text) == text).then(|| quoted(&format!("/{text}")))
    });
    let path = &shown_path(path);
    let Some(newest) = list.versions.first() else {
        return format!(
            "No snapshot of dataset {dataset} has {path}. Paths begin at the top of the dataset, not at that of a share. \
             To look for it: sudo nerofs snapshot files {dataset} NAME\n"
        );
    };
    let mut out = format!(
        "{path} in the snapshots of dataset {dataset}, the newest version first. Times are those of this machine.\n\n\
         {:<18}{:<14}Snapshot\n",
        "Changed", "Size"
    );
    for v in &list.versions {
        let also = if v.newest.id == v.oldest.id {
            String::new()
        } else {
            format!(", back to {}", v.oldest.name)
        };
        let today = if v.current { "  as it is today" } else { "" };
        // Writing to a String cannot fail.
        let _ = writeln!(
            out,
            "{:<18}{:<14}{}{also}{today}",
            local(v.changed_at, zone),
            amount(v.kind, v.size),
            v.newest.name
        );
    }
    if newest.kind == FileKind::Folder {
        out.push_str("\nA folder counts as changed when names directly in it or its rights change, not its files.\n");
    }
    let useful = list.versions.iter().find(|v| !v.current).unwrap_or(newest);
    let _ = write!(
        out,
        "\nTo bring one back beside what is there today, for example:\n  sudo nerofs snapshot recover {dataset} {} {}\n",
        quoted(&useful.newest.name),
        plain.as_deref().unwrap_or("PATH")
    );
    out
}

async fn files(
    client: &Client,
    dataset: &str,
    name: &str,
    folder: &str,
) -> Result<Output, Failure> {
    let folder = typed_path(folder)?;
    let list = snapshots(client, dataset).await?.known;
    let id = &named(&list, dataset, name)?.id;
    let (mut known, mut all, mut after) = (Vec::new(), Vec::new(), String::new());
    loop {
        let path =
            format!("/v1/datasets/{dataset}/snapshots/{id}/folder?path={folder}&limit=1000{after}");
        let mut page: Reply<FolderPage> = client.get(&path).await?;
        known.extend(page.known.entries);
        if let Some(entries) = page.all["entries"].as_array_mut() {
            all.append(entries);
        }
        let Some(next) = page.known.next else { break };
        after = format!("&after={next}");
    }
    let text = files_text(&shown_path(&folder), name, &mut known, &TimeZone::system());
    Ok(Output::new(
        json!({"entries": all, "next": null}),
        text,
        false,
    ))
}

fn files_text(
    folder: &str,
    snapshot: &str,
    entries: &mut [FolderEntry],
    zone: &TimeZone,
) -> String {
    if entries.is_empty() {
        return format!("{folder} was empty in snapshot {snapshot}.\n");
    }
    entries.sort_by_cached_key(|e| (e.kind != FileKind::Folder, shown_path(&e.name)));
    let mut out = format!(
        "{folder} in snapshot {snapshot}. Times are those of this machine.\n\n{:<18}{:<14}Name\n",
        "Changed", "Size"
    );
    for e in entries {
        // Writing to a String cannot fail.
        let _ = writeln!(
            out,
            "{:<18}{:<14}{}{}",
            local(e.changed_at, zone),
            amount(e.kind, e.size),
            shown_path(&e.name),
            if e.kind == FileKind::Folder { "/" } else { "" }
        );
    }
    out
}

async fn recover(
    client: &Client,
    dataset: &str,
    name: &str,
    path: &str,
    to: Option<&str>,
    invocation: &Invocation,
) -> Result<Output, Failure> {
    let body = SnapshotRecover {
        path: typed_path(path)?,
        to: to.map(typed_path).transpose()?,
    };
    let list = snapshots(client, dataset).await?.known;
    let id = &named(&list, dataset, name)?.id;
    let path = format!("/v1/datasets/{dataset}/snapshots/{id}/recover");
    let job = client.call(Method::POST, &path, Some(&body)).await?;
    let job = finished(client, dataset, job, invocation).await?;
    let done = job.known.result.and_then(|r| r.recovered);
    let text = done.map_or_else(|| "Done.\n".to_owned(), |done| recovered_text(name, &done));
    Ok(Output::new(job.all, text, false))
}

fn recovered_text(snapshot: &str, done: &RecoveredPath) -> String {
    let mut out = format!(
        "Back from snapshot {snapshot}: {}\n{} files in {} folders, {}. Nothing that was there has changed.\n",
        shown_path(&done.path),
        done.files,
        done.folders,
        human(done.bytes)
    );
    if done.left_out > 0 {
        // Writing to a String cannot fail.
        let _ = writeln!(
            out,
            "Left out: {} pipes, sockets or devices, which have no content.",
            done.left_out
        );
    }
    if done.owner_only > 0 {
        let _ = writeln!(
            out,
            "{} of them can be opened only by their owner, or by root if the owner changed: since the snapshot, who may\n\
             open the original was changed, or it was moved, deleted or replaced, or the copy is in another folder.\n\
             Look at the copy, then open it for others with chmod if you want to.",
            done.owner_only
        );
    }
    out
}

/// Unix seconds of what somebody typed as a time: a day, a day and a time of it, or so long ago. `end`: a day counts
/// to its end.
fn moment(option: &str, text: &str, end: bool, now: i64, zone: &TimeZone) -> Result<i64, Failure> {
    let unclear = || {
        Failure::new(
            EXIT_USAGE,
            "bad_time",
            format!("{option}: {} is no time", one_line(text)),
            "Write a day (2026-12-24), a day and a time (2026-12-24T18:30), or so long ago: 30min, 12h, 7d.",
        )
    };
    let digits = text.trim_end_matches(|c: char| c.is_ascii_alphabetic());
    let unit = match text.get(digits.len()..) {
        Some("min") => 60,
        Some("h") => 3600,
        Some("d") => 86_400,
        _ => 0,
    };
    if unit > 0 {
        let ago: Option<i64> = digits.parse::<u32>().ok().map(|n| i64::from(n) * unit);
        return ago.map(|ago| now - ago).ok_or_else(unclear);
    }
    let day = text.parse::<jiff::civil::Date>().ok();
    let at = match day.filter(|_| !text.contains([':', 'T', 't', ' '])) {
        Some(day) if end => day.at(23, 59, 59, 0),
        Some(day) => day.at(0, 0, 0, 0),
        None => text
            .parse::<jiff::civil::DateTime>()
            .map_err(|_| unclear())?,
    };
    let at = zone.to_timestamp(at).map_err(|_| unclear())?;
    Ok(at.as_second())
}

async fn audit_list(
    client: &Client,
    dataset: &str,
    search: &AuditSearch,
) -> Result<Output, Failure> {
    let (now, zone) = (now(), TimeZone::system());
    let mut path = format!("/v1/datasets/{dataset}/audit?");
    // Writing to a String cannot fail.
    if !search.kinds.is_empty() {
        let words: Vec<_> = search.kinds.iter().map(|g| g.as_str()).collect();
        let _ = write!(path, "what={}&", words.join(","));
    }
    if let Some(since) = &search.since {
        let _ = write!(
            path,
            "since={}&",
            moment("--since", since, false, now, &zone)?
        );
    }
    if let Some(until) = &search.until {
        let _ = write!(
            path,
            "until={}&",
            moment("--until", until, true, now, &zone)?
        );
    }
    if let Some(uid) = search.uid {
        let _ = write!(path, "uid={uid}&");
    }
    if let Some(name) = &search.path {
        let encoded: Vec<_> = name
            .split('/')
            .map(|n| path::encode_name(n.as_bytes()))
            .collect();
        let _ = write!(path, "path={}&", encoded.join("/"));
    }
    let count = search.count.unwrap_or(100);
    let (mut known, mut all, mut before) = (Vec::new(), Vec::new(), None::<String>);
    loop {
        let limit = (count - known.len()).min(1000);
        let place = before.map_or_else(String::new, |b| format!("&before={b}"));
        let mut page: Reply<AuditPage> = client.get(&format!("{path}limit={limit}{place}")).await?;
        known.extend(page.known.events);
        if let Some(events) = page.all["events"].as_array_mut() {
            all.append(events);
        }
        before = page.known.next;
        if before.is_none() || known.len() >= count {
            break;
        }
    }
    let text = audit_text(dataset, &known, before.is_some(), &zone);
    Ok(Output::new(
        json!({"events": all, "next": before}),
        text,
        false,
    ))
}

fn audit_name(name: &AuditName) -> String {
    match name {
        AuditName::None => "(no name)".to_owned(),
        AuditName::Known(name) => shown_path(name),
        AuditName::Erased => "(name erased)".to_owned(),
        AuditName::Damaged => "(name damaged)".to_owned(),
        AuditName::Unknown => "(name not known to this command)".to_owned(),
    }
}

const fn audit_word(kind: AuditKind) -> &'static str {
    match kind {
        AuditKind::Created | AuditKind::SpecialCreated => "made",
        AuditKind::FolderCreated => "made folder",
        AuditKind::Linked => "linked",
        AuditKind::Deleted => "deleted",
        AuditKind::FolderDeleted => "deleted folder",
        AuditKind::Renamed => "renamed",
        AuditKind::Changed => "changed",
        AuditKind::Written => "written",
        AuditKind::AdminStarted | AuditKind::AdminEnded => "administrator",
        AuditKind::Read => "read",
        AuditKind::Refused => "refused",
        AuditKind::Started
        | AuditKind::Ended
        | AuditKind::Quiet
        | AuditKind::Lost
        | AuditKind::Retired
        | AuditKind::RecordRead => "record",
        AuditKind::Unknown => "not readable",
    }
}

/// What happened, without who and when.
fn audit_what(e: &AuditEntry, zone: &TimeZone) -> String {
    let name = || audit_name(&e.path);
    let text = || one_line(e.text.as_deref().unwrap_or_default());
    let count = e.count.unwrap_or(0);
    match e.kind {
        AuditKind::Renamed if e.into_bin => format!("{}, now in the bin of the SMB bridge", name()),
        AuditKind::Renamed => format!(
            "{} -> {}{}",
            name(),
            audit_name(&e.to_path),
            if e.replaced {
                ", in the place of another file, which is gone"
            } else {
                ""
            }
        ),
        AuditKind::Changed => {
            let mut parts = Vec::new();
            parts.extend(e.mode.map(|m| format!("rights {m:04o}")));
            parts.extend(e.owner.map(|o| format!("owner {o}")));
            parts.extend(e.group.map(|g| format!("group {g}")));
            parts.extend(e.size.map(|s| format!("size {}", human(s))));
            if parts.is_empty() {
                name()
            } else {
                format!("{}: {}", name(), parts.join(", "))
            }
        }
        AuditKind::Refused => {
            let what = e.what.map_or("something", |w| match w {
                AuditKind::Read => "to read",
                AuditKind::Written => "to write",
                AuditKind::Changed => "to change rights, owner or size of",
                AuditKind::Deleted | AuditKind::FolderDeleted => "to delete",
                AuditKind::Renamed => "to rename",
                AuditKind::Created
                | AuditKind::FolderCreated
                | AuditKind::SpecialCreated
                | AuditKind::Linked => "to make",
                _ => "something with",
            });
            format!("{what} {}", name())
        }
        AuditKind::AdminStarted => format!("{}: begins", text()),
        AuditKind::AdminEnded => text(),
        AuditKind::Started if e.since.is_some() => {
            "begins again after a hard stop: the last seconds before it can be missing".to_owned()
        }
        AuditKind::Started => "begins".to_owned(),
        AuditKind::Ended => "ends in order".to_owned(),
        AuditKind::Quiet => "nothing happened".to_owned(),
        AuditKind::Lost if e.count.is_none() => {
            let since = e.since.map_or_else(
                || "everything before".to_owned(),
                |t| format!("something since {}", local_seconds(t, zone)),
            );
            format!("{since} can be missing: this part of the record is damaged or gone")
        }
        AuditKind::Lost => format!(
            "{count} events are missing here ({})",
            e.what.map_or("of some kind", audit_word)
        ),
        AuditKind::Retired => "the oldest part was removed, for its age or its size".to_owned(),
        AuditKind::RecordRead if text().starts_with("permissions") => {
            format!("somebody looked who may open a path: {}", text())
        }
        AuditKind::RecordRead if text().starts_with("story") => {
            "somebody looked at what changed in a folder".to_owned()
        }
        AuditKind::RecordRead => format!("somebody read it: {}", text()),
        AuditKind::Unknown => {
            "damaged, or written by a newer version than this command knows".to_owned()
        }
        _ => name(),
    }
}

fn audit_text(dataset: &str, events: &[AuditEntry], more: bool, zone: &TimeZone) -> String {
    if events.is_empty() {
        return format!(
            "Nothing like that is in the record of dataset {dataset}. Without options it shows the last changes: \
             sudo nerofs audit list {dataset}\n"
        );
    }
    let mut out = "The newest first. Times are those of this machine.\n\n".to_owned();
    for e in events {
        let at = e.at.map_or_else(
            || "at an unknown time".to_owned(),
            |t| local_seconds(t, zone),
        );
        let word = if e.into_bin {
            "deleted"
        } else {
            audit_word(e.kind)
        };
        // Writing to a String cannot fail.
        let _ = write!(out, "{at}  {word:<15}{}", audit_what(e, zone));
        let calls = matches!(
            e.kind,
            AuditKind::Read | AuditKind::Written | AuditKind::Refused
        );
        if let Some(count) = e
            .count
            .filter(|_| e.kind != AuditKind::Lost && e.kind != AuditKind::Retired)
        {
            let since = e.since.map_or_else(String::new, |t| {
                format!(" since {}", local_seconds(t, zone))
            });
            let bytes = e
                .bytes
                .map_or_else(String::new, |b| format!(", {}", human(b)));
            let what = if calls { "more calls" } else { "events in one" };
            let _ = write!(out, " ({count} {what}{since}{bytes})");
        }
        let mut who = Vec::new();
        who.extend(e.uid.map(|u| format!("user {u}")));
        who.extend(e.claimed_uid.map(|u| format!("who said to be user {u}")));
        // The console says for whom it asks, and the server only believes it.
        let said = |c: &str| match e.kind {
            AuditKind::RecordRead => format!("web console, for {:?}", one_line(c)),
            _ => one_line(c),
        };
        who.extend(e.caller.as_deref().map(said));
        who.extend(
            e.address
                .as_deref()
                .map(|a| format!("from {}", one_line(a))),
        );
        if !who.is_empty() {
            let _ = write!(out, "  [{}]", who.join(", "));
        }
        out.push('\n');
    }
    if more {
        out.push_str("\nThere are older ones: --count shows more, --until begins further back.\n");
    }
    out
}

/// `2026-12-24 15:04:05`, in `zone`.
fn local_seconds(secs: i64, zone: &TimeZone) -> String {
    jiff::Timestamp::from_second(secs).map_or_else(
        |_| "at an unknown time".to_owned(),
        |t| {
            t.to_zoned_datetime(zone.clone())
                .strftime("%Y-%m-%d %H:%M:%S")
                .to_string()
        },
    )
}

async fn audit_verify(
    client: &Client,
    dataset: &str,
    head: Option<String>,
    invocation: &Invocation,
) -> Result<Output, Failure> {
    let path = format!("/v1/datasets/{dataset}/audit/verify");
    let wanted = AuditVerify { head };
    let job = client.call(Method::POST, &path, Some(&wanted)).await?;
    let job = finished(client, dataset, job, invocation).await?;
    let checks = job.known.result.map(|r| r.audit).unwrap_or_default();
    let (text, problem) = audit_check_text(dataset, &checks);
    Ok(Output::new(job.all, text, problem))
}

fn audit_fault(f: &AuditFault) -> String {
    let file = f.segment.as_deref().unwrap_or("?");
    let amount = f.amount.unwrap_or(0);
    match f.kind {
        AuditFaultKind::Damaged if amount > 0 => {
            format!("{amount} bytes of file {file} cannot be read")
        }
        AuditFaultKind::Damaged => format!("file {file} cannot be read"),
        AuditFaultKind::Broken => format!(
            "file {file} does not follow the one before: something was removed, changed or put in"
        ),
        AuditFaultKind::Missing => format!(
            "{amount} events from number {} on are not there",
            f.from.as_deref().unwrap_or("?")
        ),
        AuditFaultKind::CutShort => format!(
            "file {file} ends with {amount} bytes that were not finished, as after a power cut. That alone is no damage"
        ),
        AuditFaultKind::Unknown => "something that this command does not know".to_owned(),
    }
}

/// Whether nothing is wrong but what a power cut leaves.
fn audit_whole(c: &AuditCheck) -> bool {
    let told = u64::try_from(c.faults.len()).unwrap_or(u64::MAX);
    let harmless = |f: &AuditFault| f.kind == AuditFaultKind::CutShort;
    c.faults_total <= told && c.faults.iter().all(harmless)
}

/// The text, and whether something is wrong.
fn audit_check_text(dataset: &str, checks: &[AuditCheck]) -> (String, bool) {
    let mut out = String::new();
    let mut wrong = false;
    for c in checks {
        let what = if c.rest {
            "reads and refusals"
        } else {
            "changes"
        };
        let bad = !audit_whole(c);
        wrong |= bad;
        // Writing to a String cannot fail.
        let _ = writeln!(
            out,
            "Record of {what} of dataset {dataset}: {}",
            match (&c.first, bad) {
                (_, true) => "NOT whole".to_owned(),
                (None, false) => "empty".to_owned(),
                (Some(first), false) => format!("whole from event {first} on"),
            }
        );
        for f in c.faults.iter().take(20) {
            let _ = writeln!(out, "  {}", audit_fault(f));
        }
        if c.faults_total > 20 {
            let _ = writeln!(out, "  and {} more", c.faults_total - 20);
        }
        if let Some(head) = &c.head {
            let _ = writeln!(out, "  It ends now at {head}");
        }
    }
    if wrong {
        out.push_str(
            "What is damaged cannot be repaired; the rest can be read, and new events are recorded. A bad disk does this: look \
             at `dmesg`. If the disk is well, somebody may have changed the files.\n",
        );
    }
    let asked = checks.iter().any(|c| c.head_found.is_some());
    if let Some(c) = checks.iter().find(|c| c.head_found == Some(true)) {
        // An older part that was exchanged leaves the later ends as they were.
        out.push_str(if audit_whole(c) {
            "The record once ended as you said: up to there nothing was exchanged or left out since, except old parts \
             that went for their age.\n"
        } else {
            "The record did once end as you said, but it is not whole: what is named above may have been exchanged or \
             left out since.\n"
        });
    } else if asked {
        wrong = true;
        out.push_str(
            if checks.iter().any(|c| c.head_of_this == Some(true)) {
                "Problem: this record never ended as you said. It was written anew or shortened, or that part has gone \
                 for its age.\n"
            } else {
                "Problem: that was another record than the ones that are here now. A record begins anew when its files were \
                 not brought along, after a restore or on another machine; or the line comes from another dataset. If \
                 nothing like that happened, somebody has put another record in its place.\n"
            },
        );
    } else {
        out.push_str(
            "This finds damage. It cannot find a record that somebody with all rights on this machine shortened or wrote \
             anew: for that, compare with --head and a copy of the server's log on another machine.\n",
        );
    }
    (out, wrong)
}

/// Says what is lost and has the name typed. `again`: the schedule may take another one at once. `Err` if
/// nobody can be asked.
fn ask_for_name(
    dataset: &str,
    s: &Snapshot,
    again: bool,
    collects: bool,
    zone: &TimeZone,
) -> Result<String, Failure> {
    if !io::stdin().is_terminal() {
        return Err(Failure::new(
            EXIT_USAGE,
            "not_confirmed",
            "a deleted snapshot cannot be brought back",
            "If you are sure, give its name once more: --confirm NAME",
        ));
    }
    let mut text = format!(
        "Snapshot {} of dataset {dataset}, taken {} {}.\n\
         The files of today stay as they are. What was deleted or changed since, and is in no other snapshot, is lost \
         for good.\n",
        s.name,
        local(s.taken_at, zone),
        by(s.taken_by)
    );
    if again {
        text.push_str("It is the newest one of the schedule, which will soon take another.\n");
    }
    if !collects {
        text.push_str(NOTHING_COMES_BACK);
    }
    eprint!("{}Type its name to delete it: ", clean(&text));
    let _ = io::stderr().flush();
    let mut answer = String::new();
    // An error leaves the answer empty, which is no name.
    let _ = io::stdin().read_line(&mut answer);
    Ok(answer.trim().to_owned())
}

/// Prints to standard output. A reader that has seen enough is fine; an answer that is lost is not.
fn print(text: &str, exit: u8) -> ExitCode {
    let mut out = io::stdout().lock();
    match out.write_all(text.as_bytes()).and_then(|()| out.flush()) {
        Err(e) if e.kind() != io::ErrorKind::BrokenPipe => {
            eprintln!("nerofs: the command ended, but its answer cannot be written: {e}");
            ExitCode::from(EXIT_FAILURE)
        }
        _ => ExitCode::from(exit),
    }
}

fn finish(invocation: &Invocation, result: Result<Output, Failure>) -> ExitCode {
    match result {
        Ok(output) => {
            if invocation.json {
                print(&format!("{}\n", output.json), output.exit)
            } else {
                print(&clean(&output.text), output.exit)
            }
        }
        Err(Failure { exit, error }) => {
            if invocation.json {
                let reply = ErrorReply { error };
                let text = serde_json::to_string(&reply).unwrap_or_default();
                print(&format!("{text}\n"), exit)
            } else {
                eprintln!("nerofs: {}", clean(&error.message));
                eprintln!("{}", clean(&error.next_step));
                ExitCode::from(exit)
            }
        }
    }
}

fn main() -> ExitCode {
    let args: Result<Vec<String>, _> = std::env::args_os()
        .skip(1)
        .map(std::ffi::OsString::into_string)
        .collect();
    let parsed = match args {
        Ok(args) => parse(&args),
        Err(_) => Parsed::Invalid("an argument is not valid UTF-8".to_owned()),
    };
    let invocation = match parsed {
        Parsed::Run(invocation) => invocation,
        Parsed::Help => {
            return print(&format!("{USAGE}\n"), 0);
        }
        Parsed::Version => {
            return print(&format!("nerofs {}\n", env!("CARGO_PKG_VERSION")), 0);
        }
        Parsed::NotYet(why) => {
            eprintln!("nerofs: {why}");
            return ExitCode::from(EXIT_FAILURE);
        }
        Parsed::Invalid(message) => {
            eprintln!("nerofs: {message}\nSee: nerofs --help");
            return ExitCode::from(EXIT_USAGE);
        }
    };
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build();
    let result = match runtime {
        Ok(runtime) => runtime.block_on(run(&invocation)),
        Err(e) => Err(Failure::new(
            EXIT_FAILURE,
            "internal",
            format!("cannot start: {e}"),
            "Try again; the machine may be out of memory or processes.",
        )),
    };
    finish(&invocation, result)
}

#[cfg(test)]
#[allow(clippy::unwrap_used, reason = "a failure is a failed test")]
mod tests {
    use super::{
        Action, AuditCheck, AuditEntry, AuditFaultKind, AuditGroup, AuditSearch, Bytes,
        DatasetState, JobAction, LimitsPatch, NeroNetSetting, Parsed, Scrub, ScrubActivity,
        ScrubStart, SnapshotList, SpaceCreate, SpaceWhich, Status, Subject, TimeZone, VersionList,
        audit_check_text, audit_text, clean, human, json, local, moment, needs_somebody, parse,
        quoted, scrub_text, shown_path, size, snapshots_text, status_text, typed_path,
        versions_text,
    };

    fn args(line: &str) -> Parsed {
        let words: Vec<String> = line.split_whitespace().map(str::to_owned).collect();
        parse(&words)
    }

    fn action(line: &str) -> Action {
        match args(line) {
            Parsed::Run(i) => i.action,
            other => panic_with(line, &other),
        }
    }

    #[allow(clippy::panic, reason = "a failure is a failed test")]
    fn panic_with(line: &str, got: &Parsed) -> ! {
        panic!("{line}: {got:?}")
    }

    #[test]
    fn commands_and_options_in_any_order() {
        assert_eq!(action("status"), Action::Status(None));
        assert_eq!(action("status main"), Action::Status(Some("main".into())));
        let set = Action::QuotaSet(
            "main".into(),
            Subject::User(1000),
            LimitsPatch {
                space_limit: Some(Some(Bytes(500_000_000_000))),
                files_limit: Some(None),
            },
        );
        assert_eq!(
            action("quota set main --user 1000 --space 500GB --files none"),
            set
        );
        assert_eq!(
            action("--files=none quota --space=500gb set --user=1000 main"),
            set
        );
        assert_eq!(
            action("quota check main"),
            Action::QuotaJob("main".into(), JobAction::QuotaCheck)
        );
        assert_eq!(
            action("snapshot list main"),
            Action::SnapshotList("main".into())
        );
        assert_eq!(
            action("snapshot create main before"),
            Action::SnapshotCreate("main".into(), "before".into())
        );
        assert_eq!(
            action("snapshot delete main old --confirm old"),
            Action::SnapshotDelete("main".into(), "old".into(), Some("old".into()))
        );
        for (verb, keep) in [("keep", true), ("release", false)] {
            assert_eq!(
                action(&format!("snapshot {verb} main old")),
                Action::SnapshotKeep("main".into(), "old".into(), keep)
            );
        }
        let id = "0123456789abcdef0123456789abcdef";
        assert_eq!(
            action("backup-image make main"),
            Action::ImageMake("main".into())
        );
        assert_eq!(
            action(&format!("backup-image release main {id}")),
            Action::ImageRelease("main".into(), id.into())
        );
        for (line, keep) in [("changes ok main", false), ("--keep changes ok main", true)] {
            assert_eq!(action(line), Action::ChangesOk("main".into(), keep));
        }
        assert_eq!(action("alerts neronet"), Action::NeroNet(None));
        let setting = |enabled, socket: Option<&str>| {
            Action::NeroNet(Some(NeroNetSetting {
                enabled,
                socket: socket.map(str::to_owned),
            }))
        };
        assert_eq!(action("alerts neronet off"), setting(false, None));
        assert_eq!(
            action("alerts neronet --node-socket=/x on"),
            setting(true, Some("/x"))
        );
        match args("status --socket /x --output json") {
            Parsed::Run(i) => assert!(i.json && i.socket.as_os_str() == "/x"),
            other => panic_with("status", &other),
        }
        assert_eq!(args("quota set --help"), Parsed::Help);
    }

    #[test]
    fn mistakes_are_named() {
        for (line, why) in [
            ("", "no command"),
            ("backup-image", "needs make or release"),
            ("backup-image make", "needs the name of a dataset"),
            ("backup-image release main", "which image"),
            ("backup-image release main ../x", "not the id"),
            (
                "backup-image drop main",
                "unknown command: backup-image drop",
            ),
            ("frob", "unknown command: frob"),
            ("quota", "quota needs"),
            ("changes", "changes needs ok"),
            ("changes ok", "name of a dataset"),
            ("changes undo main", "unknown command: changes undo"),
            ("changes ok main extra", "too many words"),
            ("changes ok main --keep=yes", "takes no value"),
            (
                "snapshot release main old --keep",
                "belongs to `changes ok`",
            ),
            ("quota list", "name of a dataset"),
            ("quota frob main", "unknown command: quota frob"),
            ("quota list main extra", "too many words"),
            ("quota list ../x", "not the name of a dataset"),
            ("quota show main", "say whose"),
            ("quota set main --total", "nothing to set"),
            ("quota set main --space 5GB", "say whose"),
            ("quota set main --total --user 5 --space 5GB", "once"),
            ("quota set main --total --space 5GB --space 6GB", "twice"),
            ("quota set main --user anna --space 5GB", "needs a number"),
            ("quota set main --total --files many", "whole number"),
            ("quota set main --total --space", "needs a value"),
            ("quota list main --user 5", "belong to"),
            ("status --space 5GB", "belong to"),
            ("quota off main --yes", "belongs to"),
            ("status --yes=1", "takes no value"),
            ("status --frob", "unknown option: --frob"),
            ("status --output xml", "text"),
            ("snapshot", "list, create, delete"),
            ("snapshot frob main", "unknown command: snapshot frob"),
            ("snapshot list", "name of a dataset"),
            ("snapshot list main x", "too many words"),
            ("snapshot create main", "which snapshot"),
            ("snapshot delete main", "which snapshot"),
            ("snapshot delete main x --yes", "--confirm NAME"),
            ("snapshot create main x --confirm x", "belongs to"),
            ("quota off main --confirm main", "belongs to"),
            ("alerts", "nerofs status"),
            ("alerts mail", "unknown command: alerts mail"),
            ("alerts neronet maybe", "on or off"),
            ("alerts neronet on now", "too many words"),
            ("alerts neronet off --node-socket /x", "belongs to"),
            ("status --node-socket /x", "belongs to"),
        ] {
            match args(line) {
                Parsed::Invalid(m) => assert!(m.contains(why), "{line}: {m}"),
                other => panic_with(line, &other),
            }
        }
    }

    #[test]
    fn the_record_is_searched_and_checked() {
        let search = AuditSearch {
            kinds: vec![AuditGroup::Deleted, AuditGroup::Renamed],
            path: Some("/a/b".into()),
            uid: Some(1000),
            since: Some("7d".into()),
            until: None,
            count: Some(5),
        };
        assert_eq!(
            action(
                "audit list main --kind deleted,renamed --path /a/b --user 1000 --since=7d --count 5"
            ),
            Action::AuditList("main".into(), search)
        );
        assert_eq!(
            action("audit verify main --head 7:ab"),
            Action::AuditVerify("main".into(), Some("7:ab".into()))
        );
        for (line, why) in [
            ("audit", "list or verify"),
            ("audit list", "name of a dataset"),
            ("audit erase main", "unknown command: audit erase"),
            ("audit list main other", "too many words"),
            ("audit list main --kind read,made", "not together"),
            ("audit list main --kind painted", "the kinds are"),
            ("audit list main --count 0", "above 0"),
            ("audit list main --path a --path b", "twice"),
            ("audit list main --group 5", "--user only"),
            ("audit list main --head 7:ab", "--head belongs to"),
            ("audit verify main --since 7d", "belong to `audit list`"),
            ("status --kind read", "belong to `audit list`"),
        ] {
            match args(line) {
                Parsed::Invalid(m) => assert!(m.contains(why), "{line}: {m}"),
                other => panic_with(line, &other),
            }
        }
    }

    #[test]
    fn times_are_days_moments_or_so_long_ago() {
        let rome = TimeZone::fixed(jiff::tz::offset(1));
        let at = |text: &str, end| moment("--since", text, end, 1_000_000, &rome).ok();
        assert_eq!(at("2h", false), Some(1_000_000 - 7200));
        assert_eq!(at("30min", false), Some(1_000_000 - 1800));
        assert_eq!(at("7d", true), Some(1_000_000 - 604_800));
        assert_eq!(at("1970-01-02", false), Some(86_400 - 3600));
        assert_eq!(at("1970-01-02", true), Some(2 * 86_400 - 3601));
        for text in ["1970-01-02T10:30", "1970-01-02 10:30:00"] {
            assert_eq!(at(text, true), Some(86_400 + 9 * 3600 + 1800), "{text}");
        }
        for bad in [
            "",
            "h",
            "-2h",
            "2w",
            "2",
            "yesterday",
            "2026-13-01",
            "99999999999d",
        ] {
            assert_eq!(at(bad, false), None, "{bad}");
        }
    }

    #[test]
    fn a_record_is_told_in_lines_that_nobody_else_writes() {
        let events: Vec<AuditEntry> = serde_json::from_value(json!([
            {"number": "9", "kind": "deleted", "at": 100, "uid": 1000, "claimed_uid": 0, "address": "192.0.2.1",
             "caller": "x\n1970-01-01 forged", "path": {"known": "/a%0A1970-01-01%1B%5B2J"}},
            {"number": "8", "kind": "written", "at": 90, "since": 30, "count": 4, "bytes": "2048", "uid": 5,
             "path": {"known": "/b"}},
            {"number": "7", "kind": "renamed", "at": 80, "path": {"known": "/s/c"}, "into_bin": true,
             "to_path": {"known": "/s/.nerosmb-deleted/1000/c"}},
            {"number": "6", "kind": "renamed", "at": 80, "path": "erased", "to_path": "damaged", "replaced": true},
            {"number": "5", "kind": "refused", "at": 80, "what": "written", "path": {"known": "/b"}},
            {"number": "4", "kind": "changed", "at": 80, "mode": 420, "size": "0", "path": {"known": "d"}},
            {"number": "3", "kind": "lost", "at": 80, "count": 12, "what": "deleted"},
            {"number": "3", "kind": "lost", "at": 80, "since": 70},
            {"number": "3", "kind": "lost", "at": 80},
            {"number": "2", "kind": "painted", "at": 80},
            {"number": "2", "kind": "record_read", "at": 80, "caller": "user 0", "text": "changes"},
            {"number": "1", "kind": "admin_ended", "at": 80, "text": "snapshot_create x\u{1b}[1m done"},
        ]))
        .unwrap();
        let text = audit_text("main", &events, true, &TimeZone::UTC);
        assert_eq!(text.lines().count(), 2 + events.len() + 2, "{text}");
        assert!(!text.contains('\u{1b}'));
        for part in [
            "1970-01-01 00:01:40  deleted        /a\\u{a}1970-01-01\\u{1b}[2J",
            "user 1000, who said to be user 0, x\\u{a}1970-01-01 forged, from 192.0.2.1]",
            "written        /b (4 more calls since 1970-01-01 00:00:30, 2.0 KiB)",
            "deleted        /s/c, now in the bin",
            "(name erased) -> (name damaged), in the place of another file",
            "refused        to write /b",
            "d: rights 0644, size 0 B",
            "12 events are missing here (deleted)",
            "not readable   damaged, or written by a newer",
            "--count shows more",
            "something since 1970-01-01 00:01:10 can be missing: this part of the record is damaged",
            "everything before can be missing",
            "somebody read it: changes  [web console, for \"user 0\"]",
        ] {
            assert!(text.contains(part), "{part}: {text}");
        }
        assert!(audit_text("main", &[], false, &TimeZone::UTC).contains("Nothing like that"));
        assert_eq!(shown_path("/a%0Ab"), "/a\\u{a}b");
    }

    #[test]
    fn a_check_of_the_record_says_what_it_cannot_see() {
        let mut checks: Vec<AuditCheck> = serde_json::from_value(json!([
            {"rest": false, "first": "4", "head": "9:ab", "faults_total": 1,
             "faults": [{"kind": "cut_short", "segment": "2", "amount": 7}]},
            {"rest": true, "first": null, "head": null, "faults_total": 0, "faults": []},
        ]))
        .unwrap();
        let (text, wrong) = audit_check_text("main", &checks);
        assert!(!wrong);
        for part in [
            "whole from event 4 on",
            "after a power cut",
            "empty",
            "It cannot find",
        ] {
            assert!(text.contains(part), "{part}: {text}");
        }
        checks[1].head_found = Some(false);
        checks[0].head_found = Some(true);
        let (text, wrong) = audit_check_text("main", &checks);
        assert!(!wrong && text.contains("once ended as you said"), "{text}");
        checks[0].head_found = Some(false);
        let (text, wrong) = audit_check_text("main", &checks);
        assert!(wrong && text.contains("another record than"), "{text}");
        checks[0].head_of_this = Some(true);
        let (text, wrong) = audit_check_text("main", &checks);
        assert!(
            wrong && text.contains("written anew or shortened"),
            "{text}"
        );
        checks[0].head_found = Some(true);
        checks[0].faults[0].kind = AuditFaultKind::Broken;
        let (text, wrong) = audit_check_text("main", &checks);
        assert!(wrong && text.contains("NOT whole") && text.contains("removed, changed or put in"));
        assert!(!text.contains("nothing was exchanged") && text.contains("but it is not whole"));
    }

    #[test]
    fn scrub_commands() {
        assert_eq!(action("scrub status"), Action::ScrubStatus(None));
        assert_eq!(
            action("scrub status main"),
            Action::ScrubStatus(Some("main".into()))
        );
        let start = |s3_full| Action::ScrubStart("main".into(), ScrubStart { s3_full });
        assert_eq!(action("scrub start main"), start(false));
        assert_eq!(action("scrub start --s3-full main --yes"), start(true));
        assert_eq!(action("scrub stop main"), Action::ScrubStop("main".into()));
        for (line, why) in [
            ("scrub", "status, start or stop"),
            ("scrub start", "name of a dataset"),
            ("scrub findings main", "unknown command: scrub findings"),
            ("scrub stop main other", "too many words"),
            ("scrub start main --yes", "--yes belongs to"),
            ("scrub stop main --s3-full", "--s3-full belongs to"),
            ("scrub start main --s3-full=1", "takes no value"),
        ] {
            match args(line) {
                Parsed::Invalid(m) => assert!(m.contains(why), "{line}: {m}"),
                other => panic_with(line, &other),
            }
        }
    }

    #[test]
    fn spaces_take_a_size_and_a_number() {
        let create = |beside_closed| {
            Action::SpaceCreate(SpaceCreate {
                name: "anna".into(),
                space_limit: Bytes(1 << 30),
                beside_closed,
            })
        };
        assert_eq!(action("space create anna --size 1GiB"), create(false));
        assert_eq!(
            action("space create --beside-closed anna --size=1GiB"),
            create(true)
        );
        assert_eq!(
            action("space open anna --id 7"),
            Action::SpaceAccess(true, "anna".into(), SpaceWhich { id: Some(7) })
        );
        for (line, why) in [
            ("space", "list, create, limit, close or open"),
            ("space create", "name of a space"),
            ("space create anna", "--size 100GB"),
            ("space create anna --size none", "whole number"),
            ("space create Anna --size 1GiB", "small letters"),
            ("space create ../x --size 1GiB", "small letters"),
            ("space create anna --size 1GiB --id 3", "--id belongs to"),
            ("space close anna --size 1GiB", "--size belongs to"),
            ("space open anna --beside-closed", "--beside-closed belongs"),
            ("space delete anna", "no command deletes a space"),
            ("space rename anna", "unknown command: space rename"),
            ("space close anna bruno", "too many words"),
        ] {
            match args(line) {
                Parsed::Invalid(m) => assert!(m.contains(why), "{line}: {m}"),
                other => panic_with(line, &other),
            }
        }
    }

    #[test]
    fn a_check_says_what_was_found_and_what_cannot_be_known() {
        let mut s: Scrub = serde_json::from_value(json!({
            "activity": "running", "resumes_in_seconds": null, "enabled": true, "interval_days": 30,
            "max_mib_per_second": 32, "contents_checked": false, "s3_bytes": null, "damaged": 0,
            "damage_incomplete": false, "unclear": 0, "disk_silent": false, "late": false,
            "last_repaired_at": null,
            "checks": [
                {"part": "data", "running": false, "started_at": 100, "completed_at": 100, "result": "not_checkable"},
                {"part": "journal", "running": false, "started_at": 100, "completed_at": 3700, "result": "intact"},
                {"part": "metadata", "running": true, "started_at": 7000, "completed_at": null, "result": "unclear"},
                {"part": "name_index", "running": false, "started_at": null, "completed_at": null, "result": null},
            ],
        }))
        .unwrap();
        let text = |s: &Scrub| {
            let mut out = String::new();
            scrub_text(&mut out, "main", s, 7300);
            out
        };
        let healthy = text(&s);
        for part in [
            "Check   running",
            "every 30 days, at most 32 MiB",
            "cannot be checked",
            "intact, 1 h 0 min ago",
            "running for 5 min, nothing found so far",
            "not checked yet",
            "plain files have no checksum",
        ] {
            assert!(healthy.contains(part), "{part}: {healthy}");
        }
        assert!(!healthy.contains("Problem") && !healthy.contains("Warning"));
        s.damaged = 2;
        s.disk_silent = true;
        s.late = true;
        s.activity = ScrubActivity::Stopped;
        s.resumes_in_seconds = Some(7200);
        let bad = text(&s);
        for part in [
            "damaged and not repaired: 2.",
            "answers no read",
            "Warning",
            "goes on in 2 h 0 min",
        ] {
            assert!(bad.contains(part), "{part}: {bad}");
        }
    }

    #[test]
    fn what_cannot_work_yet_says_why() {
        for line in [
            "snapshot restore main x --yes",
            "snapshot rollback main x",
            "erase main",
            "gc main",
        ] {
            assert!(matches!(args(line), Parsed::NotYet(_)), "{line}");
        }
    }

    #[test]
    fn sizes_need_an_exact_unit() {
        assert_eq!(size("--space", "0B"), Ok(Bytes(0)));
        assert_eq!(size("--space", "500GB"), Ok(Bytes(500_000_000_000)));
        assert_eq!(size("--space", "500GiB"), Ok(Bytes(536_870_912_000)));
        assert_eq!(size("--space", "2tib"), Ok(Bytes(2_199_023_255_552)));
        let e = size("--space", "500G").unwrap_err();
        assert!(e.contains("500GB") && e.contains("500GiB"), "{e}");
        for bad in ["", "GB", "500", "-5GB", "1.5GB", "5 GB", "5XB"] {
            assert!(size("--space", bad).is_err(), "{bad:?}");
        }
        assert!(size("--space", &format!("{}PB", u128::MAX)).is_err());
    }

    #[test]
    fn alerts_are_told_in_words_and_once() {
        let mut status: Status = serde_json::from_value(json!({
            "version": "1", "uptime_seconds": 9000, "alerts_checked_at": 10_000,
            "datasets": [{
                "name": "main", "id": null, "state": "read_only", "problems": [], "space": null,
                "quota_accounting": false, "last_job": null,
                "alerts": [
                    {"code": "dataset-read-only", "severity": "urgent", "since": 1,
                     "message": "said above", "next_step": "x"},
                    {"code": "disk-low", "severity": "warning", "since": 2800,
                     "message": "nearly full", "next_step": "make room"},
                    {"code": "of-tomorrow", "severity": "new", "since": 99_999,
                     "message": "something new", "next_step": "look"},
                ],
            }],
        }))
        .unwrap();
        let text = status_text(&status, 10_000);
        assert!(!text.contains("said above"), "{text}");
        assert!(
            text.contains("Warning: nearly full (for 2 h 0 min).\n  What to do: make room"),
            "{text}"
        );
        // A clock that was put back does not lead to nonsense.
        assert!(text.contains("Problem: something new (for 0 s)."), "{text}");
        assert!(!text.contains("stopped looking"), "{text}");
        assert!(status_text(&status, 10_301).contains("stopped looking"));
        assert!(needs_somebody(&status, 10_000));
        let main = status.datasets.first_mut().unwrap();
        main.state = DatasetState::Writable;
        assert!(needs_somebody(&status, 10_000));
        let main = status.datasets.first_mut().unwrap();
        main.alerts.retain(|a| a.code == "disk-low");
        assert!(!needs_somebody(&status, 10_000));
        assert!(needs_somebody(&status, 10_301));
        status.uptime_seconds = 5;
        assert!(!status_text(&status, 10_301).contains("stopped looking"));
    }

    #[test]
    fn old_versions_by_command() {
        assert_eq!(
            action("snapshot recover main monday a/b --to=/c"),
            Action::SnapshotRecover(
                "main".into(),
                "monday".into(),
                "a/b".into(),
                Some("/c".into())
            )
        );
        assert_eq!(
            action("snapshot files main monday"),
            Action::SnapshotFiles("main".into(), "monday".into(), "/".into())
        );
        for line in [
            "snapshot recover main monday",
            "snapshot recover main",
            "snapshot versions main",
            "snapshot files main",
            "snapshot versions main a b",
            "snapshot versions main a --to b",
            "snapshot recover main monday a --to b --to c",
            "snapshot recover main monday a --yes",
        ] {
            assert!(matches!(args(line), Parsed::Invalid(_)), "{line}");
        }
        assert_eq!(typed_path("così/100%/").unwrap(), "/cos%C3%AC/100%25");
        assert_eq!(
            shown_path("/cos%C3%AC/100%25%1B[1m"),
            "/così/100%\\u{1b}[1m"
        );
        assert!(typed_path("a/../b").is_err());
        assert_eq!(quoted("/a b/it's"), "'/a b/it'\\''s'");

        let shot =
            |name: &str| json!({"id": name, "name": name, "taken_at": 0, "taken_by": "manual"});
        let list: VersionList = serde_json::from_value(json!({"versions": [
            {"kind": "file", "size": "2500", "changed_at": 1_766_577_840, "newest": shot("d"), "oldest": shot("c"), "current": true},
            {"kind": "file", "size": "7", "changed_at": 1_766_571_840, "newest": shot("b"), "oldest": shot("b"), "current": false},
        ]}))
        .unwrap();
        let zone = TimeZone::fixed(jiff::tz::offset(1));
        let text = versions_text("main", "/my%20plan", &list, &zone);
        for line in [
            "2025-12-24 13:04  2.4 KiB       d, back to c  as it is today",
            "2025-12-24 11:24  7 B           b",
            "  sudo nerofs snapshot recover main b '/my plan'",
        ] {
            assert!(text.lines().any(|l| l == line), "{line}\n{text}");
        }
        for odd in ["/%1B[31m", "/%FF"] {
            let text = versions_text("main", odd, &list, &zone);
            assert!(text.ends_with("recover main b PATH\n"), "{text}");
        }
    }

    #[test]
    fn snapshots_are_listed_in_words() {
        let taken = |name: &str, by: &str, more: serde_json::Value| {
            let mut s = json!({"id": "7", "name": name, "taken_at": 1_766_577_840, "taken_by": by});
            for (key, value) in more.as_object().unwrap() {
                s[key] = value.clone();
            }
            s
        };
        let mut list: SnapshotList = serde_json::from_value(json!({
            "most": 256, "collects": true,
            "schedule": {
                "hourly": 24, "daily": 30, "weekly": 0, "monthly": 0, "expires": false,
                "next_not_before": 1_766_581_200, "last_success": null,
                "problem": {"code": "x", "message": "a wrong date", "next_step": "look"},
            },
            "snapshots": [
                taken("auto-2025-12-24-1204Z", "schedule", json!({"goes": true})),
                taken("mine", "manual", json!({})),
                taken("kept", "robot", json!({"held_until": 1_766_581_200})),
            ],
        }))
        .unwrap();
        let zone = TimeZone::fixed(jiff::tz::offset(1));
        let text = snapshots_text("main", &list, &zone);
        for line in [
            "Dataset main has 3 of at most 256 snapshots.",
            "By schedule: the last snapshot of each of 24 hours, 30 days.",
            "Old ones stay, because of expire = false or gc_interval_secs = 0.",
            "The next one: not before 2025-12-24 14:00, and only if something has changed.",
            "The schedule has not done all its work since the server started.",
            "Problem: a wrong date.",
            "  What to do: look",
            "2025-12-24 13:04  by schedule       auto-2025-12-24-1204Z  is not needed any more and goes by itself",
            "2025-12-24 13:04  by hand           mine",
            "2025-12-24 13:04  otherwise         kept                   has a hold until 2025-12-24 14:00",
        ] {
            assert!(text.lines().any(|l| l == line), "{line}\n{text}");
        }
        assert!(!text.contains("frees no room"), "{text}");
        list.collects = false;
        // The problem is not that of a full list.
        list.most = 19;
        let text = snapshots_text("main", &list, &zone);
        assert!(
            text.contains("Warning: dataset main has 3")
                && text.contains("frees no room for files"),
            "{text}"
        );
        (list.most, list.collects) = (256, true);
        list.schedule = None;
        assert!(!snapshots_text("main", &list, &zone).contains("Warning"));
        list.most = 19;
        let text = snapshots_text("main", &list, &zone);
        assert!(
            text.contains("None is taken by schedule.\nWarning: dataset main has 3"),
            "{text}"
        );
        assert_eq!(local(i64::MAX, &zone), "at an unknown time");
    }

    #[test]
    fn an_answer_without_alerts_is_understood() {
        let old = json!({"version": "1", "uptime_seconds": 9000, "datasets": []});
        let status: Status = serde_json::from_value(old).unwrap();
        assert!(!status_text(&status, 10_000).contains("stopped looking"));
    }

    #[test]
    fn numbers_are_readable_and_never_too_large() {
        for (n, text) in [
            (0, "0 B"),
            (1023, "1023 B"),
            (1024, "1.0 KiB"),
            (1_048_575, "1023.9 KiB"),
            (1_048_576, "1.0 MiB"),
            (1_610_612_736, "1.5 GiB"),
        ] {
            assert_eq!(human(Bytes(n)), text);
        }
        assert!(human(Bytes(u128::MAX)).ends_with(" EiB"));
    }

    #[test]
    fn text_cannot_control_the_terminal() {
        assert_eq!(
            clean("a\u{1b}[31m\r\u{9b}b\nc"),
            "a\\u{1b}[31m\\u{d}\\u{9b}b\nc"
        );
        assert_eq!(clean("a\u{202e}b\u{200b}è"), "a\\u{202e}b\\u{200b}è");
    }
}
