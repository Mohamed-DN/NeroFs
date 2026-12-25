// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Mohamed-DN and NeroFS contributors
// Additional permission under AGPL-3.0 section 7: NeroFS Plugin Exception 1.0 (LICENSE-EXCEPTION.md)

//! Old versions over the admin channel: what a snapshot holds, which versions a path had, and one file or
//! folder brought back (`plan/phase-3/WP-3-RECOVER.md`). Only for the administrator: names of files are not
//! shown on the socket of the owner's page.

use std::sync::Arc;
use std::sync::atomic::Ordering;

use hyper::StatusCode;
use jiff::tz::TimeZone;
use nerofs_api::{
    ApiError, Bytes, FileKind, FolderEntry, FolderPage, Job, JobAction, JobResult, MAX_PAGE,
    PathVersion, RecoveredPath, SnapshotRecover, VersionList, path,
};
use nerofs_core::{Error, ErrorKind};
use nerofs_metadata::snapshot::SnapshotRecord;
use nerofs_vfs::FileType;
use nerofs_vfs::vfs::RecoverRequest;

use super::{Answer, Caller, Change, Slot, State, new_job, to_api};
use crate::datasets::AdminDataset;

type Names = Vec<Vec<u8>>;

/// The parameters of a question about files.
pub(super) struct Question {
    pub(super) path: Names,
    pub(super) after: u64,
    pub(super) limit: u32,
}

pub(super) const fn kind(t: FileType) -> FileKind {
    match t {
        FileType::Regular => FileKind::File,
        FileType::Directory => FileKind::Folder,
        FileType::Symlink => FileKind::Link,
        _ => FileKind::Other,
    }
}

pub(super) fn names(caller: &Caller, text: &str) -> Answer<Names> {
    path::decode(text).map_err(|e| caller.bad_request(e.to_string()))
}

/// `path`, and for a page `after` and `limit`, each at most once.
pub(super) fn question(caller: &Caller, query: Option<&str>, pages: bool) -> Answer<Question> {
    let (mut wanted, mut after, mut limit) = (None, None, None);
    let pairs = query.unwrap_or_default().split('&');
    for pair in pairs.filter(|p| !p.is_empty()) {
        match pair.split_once('=') {
            Some(("path", v)) if wanted.is_none() => wanted = Some(names(caller, v)?),
            Some(("after", v)) if pages && after.is_none() => {
                let n = v
                    .parse()
                    .map_err(|_| caller.bad_request("after is a number"))?;
                after = Some(n);
            }
            Some(("limit", v)) if pages && limit.is_none() => {
                let most = u32::try_from(MAX_PAGE).unwrap_or(u32::MAX);
                let n = v.parse().ok().filter(|n| (1..=most).contains(n));
                limit = Some(n.ok_or_else(|| {
                    caller.bad_request(format!("limit must be a number from 1 to {MAX_PAGE}"))
                })?);
            }
            _ => {
                return Err(caller
                    .bad_request("the parameter is path; a folder also takes after and limit"));
            }
        }
    }
    Ok(Question {
        path: wanted.ok_or_else(|| caller.bad_request("the parameter path is missing"))?,
        after: after.unwrap_or(0),
        limit: limit.unwrap_or(200),
    })
}

/// What a copy from this snapshot has in its name, if the name is taken.
pub(super) fn label(snapshot: &SnapshotRecord) -> String {
    label_of(jiff::Timestamp::from_second(snapshot.created.secs()).unwrap_or_default())
}

pub(super) fn label_of(taken: jiff::Timestamp) -> String {
    // No colon: Windows takes none in a name.
    let taken = taken.to_zoned_datetime(TimeZone::system());
    taken.strftime("%Y-%m-%d %H.%M").to_string()
}

fn explain(who: &Caller, dataset: &str, e: &Error) -> ApiError {
    let (_, error) = match e.kind() {
        ErrorKind::NotFound | ErrorKind::Stale => who.no_such_snapshot(dataset),
        ErrorKind::QuotaExceeded => who.refuse(
            StatusCode::CONFLICT,
            "over_quota",
            "the copy would go over a limit of the dataset or of whom the files belong to; nothing was recovered",
            format!(
                "`nerofs quota list {dataset}` shows the limits. Recover less, or raise the limit with `nerofs quota set`."
            ),
        ),
        ErrorKind::NoSpace => who.refuse(
            StatusCode::INSUFFICIENT_STORAGE,
            "no_space",
            format!("there is no room for the copy, so nothing was recovered: {}", e.message()),
            "Make room on the disks of journal_dir, metadata_dir and data_dir, or recover less.",
        ),
        ErrorKind::Corrupt => who.refuse(
            StatusCode::INTERNAL_SERVER_ERROR,
            "damaged",
            "a file in this snapshot is damaged, so nothing was recovered",
            format!(
                "Try another version (nerofs snapshot versions {dataset} PATH) or one file at a time. Then check \
                 everything: nerofs scrub start {dataset}"
            ),
        ),
        ErrorKind::Unavailable => who.refuse(
            StatusCode::SERVICE_UNAVAILABLE,
            "interrupted",
            e.message(),
            "Run the command again.",
        ),
        _ => who.engine_error(dataset, e),
    };
    error
}

impl State {
    pub(super) async fn folder(
        &self,
        caller: &Caller,
        slot: &Arc<Slot>,
        id: u64,
        asked: Question,
    ) -> Answer<FolderPage> {
        self.snapshots(caller, slot).await?;
        let page = self
            .read(caller, slot, move |dataset| {
                match dataset.snapshot_folder(id, &asked.path, asked.after, asked.limit) {
                    Err(e)
                        if matches!(
                            e.kind(),
                            ErrorKind::NotFound | ErrorKind::NotADirectory | ErrorKind::Stale
                        ) =>
                    {
                        Ok(Err(e.kind()))
                    }
                    other => other.map(Ok),
                }
            })
            .await?;
        let (entries, next) = page.map_err(|why| match why {
            ErrorKind::Stale => caller.no_such_snapshot(slot.dataset.name()),
            _ => caller.refuse(
                StatusCode::NOT_FOUND,
                "no_such_folder",
                "the snapshot has no such folder",
                "Paths begin at the top of the dataset, not at that of a share. Without a folder the top is shown.",
            ),
        })?;
        let entries = entries.into_iter().map(|(name, attr)| FolderEntry {
            name: path::encode_name(&name),
            kind: kind(attr.file_type),
            size: Bytes(u128::from(attr.size)),
            changed_at: attr.mtime.secs(),
        });
        Ok(FolderPage {
            entries: entries.collect(),
            next: next.map(|n| n.to_string()),
        })
    }

    pub(super) async fn versions(
        &self,
        caller: &Caller,
        slot: &Arc<Slot>,
        asked: Question,
    ) -> Answer<VersionList> {
        self.snapshots(caller, slot).await?;
        let found = self
            .read(caller, slot, move |dataset| {
                dataset.path_versions(&asked.path)
            })
            .await?;
        let versions = found.iter().map(|v| PathVersion {
            kind: kind(v.attr.file_type),
            size: Bytes(u128::from(v.attr.size)),
            changed_at: v.attr.mtime.secs(),
            newest: to_api(&v.newest),
            oldest: to_api(&v.oldest),
            current: v.current,
        });
        Ok(VersionList {
            versions: versions.collect(),
        })
    }

    pub(super) async fn recover(
        self: &Arc<Self>,
        caller: &Caller,
        slot: &Arc<Slot>,
        id: u64,
        wanted: SnapshotRecover,
    ) -> Answer<Job> {
        let from = names(caller, &wanted.path)?;
        let to = wanted.to.as_deref().map(|t| names(caller, t)).transpose()?;
        let into = to
            .as_deref()
            .unwrap_or(&from[..from.len().saturating_sub(1)]);
        let dataset = slot.dataset.name();
        // The engine explains why the top itself cannot come back.
        if self.spaces_dataset.get().is_some_and(|d| d == dataset)
            && !from.is_empty()
            && crate::spaces::is_ours(into)
        {
            return Err(caller.refuse(
                StatusCode::CONFLICT,
                "holds_spaces",
                "the copy would lie among the spaces, where only the server makes folders; nothing was recovered",
                format!(
                    "Bring back what is in the space, one file or folder at a time: \
                     nerofs snapshot recover {dataset} SNAPSHOT /open/NAME/FILE"
                ),
            ));
        }
        let busy = Self::busy_permit(caller, slot)?;
        let now = self.snapshots(caller, slot).await?;
        let Some(found) = now.records.into_iter().find(|s| s.snapshot_id == id) else {
            return Err(caller.no_such_snapshot(slot.dataset.name()));
        };
        let label = label(&found);
        let change = Change {
            action: JobAction::SnapshotRecover.as_str(),
            subject: found.name.clone(),
            values: format!(
                "id={id} path={} to={}",
                wanted.path,
                wanted.to.as_deref().unwrap_or("-")
            ),
        };
        let state = Arc::clone(self);
        let run = move |dataset: &dyn AdminDataset| {
            let request = RecoverRequest {
                snapshot: id,
                path: &from,
                to: to.as_deref(),
                label: &label,
            };
            let done = dataset.recover(request, &|| state.stopping.load(Ordering::SeqCst))?;
            let folder = to
                .as_deref()
                .unwrap_or(&from[..from.len().saturating_sub(1)]);
            Ok(JobResult {
                changed: true,
                snapshot: Some(to_api(&found)),
                recovered: Some(RecoveredPath {
                    path: path::encode(&[folder, &[done.name]].concat()),
                    files: done.files,
                    folders: done.folders,
                    bytes: Bytes(u128::from(done.bytes)),
                    left_out: done.left_out,
                    owner_only: done.owner_only,
                }),
                ..JobResult::default()
            })
        };
        let job = new_job(caller, JobAction::SnapshotRecover);
        self.work(caller, slot, busy, job, change, run, explain)
    }
}
