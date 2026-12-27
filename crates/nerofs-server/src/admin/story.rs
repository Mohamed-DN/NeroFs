// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Mohamed-DN and NeroFS contributors
// Additional permission under AGPL-3.0 section 7: NeroFS Plugin Exception 1.0 (LICENSE-EXCEPTION.md)

//! The story of one folder (`plan/phase-3/WP-3-STORY.md`): how much changed below it from one snapshot to the next,
//! and what differs between one of them and today. For the owner on the socket with the record, under the same rules
//! as [`super::permissions`]; for a person in [`super::my`].

use std::sync::Arc;
use std::sync::atomic::Ordering;
use std::time::Instant;

use hyper::StatusCode;
use nerofs_api::story::{
    Change, Compared, Difference, Differences, MAX_DIFFERENCES, Moment, Side, Story,
};
use nerofs_api::{Bytes, path};
use nerofs_core::audit::EventKind;
use nerofs_core::{Error, ErrorKind, Result};
use nerofs_vfs::FileType;
use nerofs_vfs::vfs::{
    FolderChange, FolderChanges, FolderCompared, FolderDifference, FolderSide, FolderStory,
};

use super::audit::has_record;
use super::{
    Answer, Caller, Door, EndsWithCaller, Refusal, SEARCH_TIME, STORY_TIME, Slot, State, audit,
    recover,
};
use crate::datasets::AdminDataset;
use crate::logging::AUDIT_TARGET;

/// The parameters of a question.
#[derive(Debug, PartialEq, Eq)]
pub(super) struct Asked {
    pub(super) path: Vec<Vec<u8>>,
    pub(super) page: Page,
    by: Option<String>,
}

/// Which of the differences.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) struct Page {
    change: Option<FolderChange>,
    after: usize,
    limit: usize,
}

/// `path`, on the socket with the record `by`, and for the differences `change`, `after` and `limit`; each at most
/// once.
pub(super) fn question(caller: &Caller, query: Option<&str>, pages: bool) -> Answer<Asked> {
    let bad = |why: &str| caller.bad_request(why);
    let (mut wanted, mut by) = (None, None);
    let (mut change, mut after, mut limit) = (None, None, None);
    let pairs = query.unwrap_or_default().split('&');
    for pair in pairs.filter(|p| !p.is_empty()) {
        match pair.split_once('=') {
            Some(("path", v)) if wanted.is_none() => wanted = Some(recover::names(caller, v)?),
            Some(("by", v)) if by.is_none() && caller.door == Door::Audit => {
                by = Some(audit::asker(caller, v)?);
            }
            Some(("change", v)) if pages && change.is_none() => {
                change = Some(match v {
                    "gone" => FolderChange::Gone,
                    "changed" => FolderChange::Changed,
                    "moved" => FolderChange::Moved,
                    "new" => FolderChange::New,
                    _ => return Err(bad("change is gone, changed, moved or new")),
                });
            }
            Some(("after", v)) if pages && after.is_none() => {
                let n = v.parse::<usize>();
                after = Some(n.map_err(|_| bad("after is a number"))?);
            }
            Some(("limit", v)) if pages && limit.is_none() => {
                let n = v.parse().ok().filter(|n| (1..=MAX_DIFFERENCES).contains(n));
                limit = Some(n.ok_or_else(|| {
                    caller.bad_request(format!(
                        "limit must be a number from 1 to {MAX_DIFFERENCES}"
                    ))
                })?);
            }
            _ => {
                return Err(bad(
                    "the parameter is path; the changes also take change, after and limit",
                ));
            }
        }
    }
    if caller.door == Door::Audit && by.is_none() {
        return Err(bad(
            "the parameter by is missing: who asks is in the record",
        ));
    }
    Ok(Asked {
        path: wanted.ok_or_else(|| bad("the parameter path is missing"))?,
        page: Page {
            change,
            after: after.unwrap_or(0),
            limit: limit.unwrap_or(200),
        },
        by,
    })
}

const fn counts(c: FolderChanges) -> Differences {
    Differences {
        new: c.new,
        changed: c.changed,
        moved: c.moved,
        gone: c.gone,
    }
}

pub(super) fn story_of(found: &FolderStory) -> Story {
    let moments = found.moments.iter().map(|(snapshot, since)| Moment {
        id: snapshot.snapshot_id.to_string(),
        taken_at: snapshot.created.secs(),
        since: since.map(counts),
    });
    Story {
        moments: moments.collect(),
        today: found.today.map(counts),
        there_today: found.there_today,
    }
}

fn difference(d: &FolderDifference, with_number: bool) -> Difference {
    let side = |s: &FolderSide| Side {
        path: path::encode(&s.path),
        size: Bytes(u128::from(s.size)),
        changed_at: s.mtime.secs(),
    };
    Difference {
        change: match d.change {
            FolderChange::Gone => Change::Gone,
            FolderChange::Changed => Change::Changed,
            FolderChange::Moved => Change::Moved,
            FolderChange::New => Change::New,
        },
        kind: recover::kind(d.file_type),
        inode: with_number.then(|| d.ino.get().to_string()),
        then: d.then.as_ref().map(side),
        now: d.now.as_ref().map(side),
        files: d.files.filter(|_| d.file_type == FileType::Directory),
    }
}

/// One page of `found`. `with_number`: for the owner, who can ask the record for the file.
pub(super) fn page_of(found: &FolderCompared, page: Page, with_number: bool) -> Compared {
    let wanted = |d: &&FolderDifference| page.change.is_none_or(|c| c == d.change);
    let mut rest = found.differences.iter().filter(wanted).skip(page.after);
    let differences = rest.by_ref().take(page.limit);
    let differences = differences.map(|d| difference(d, with_number)).collect();
    let end = page.after.saturating_add(page.limit);
    Compared {
        total: counts(found.total),
        differences,
        next: rest.next().map(|_| end.to_string()),
        partial: !found.complete,
    }
}

impl State {
    pub(super) async fn story(
        self: &Arc<Self>,
        caller: &Caller,
        slot: &Arc<Slot>,
        asked: Asked,
    ) -> Answer<Story> {
        let (path, by) = (asked.path, asked.by);
        let found = self.look_back(caller, slot, by, "story", move |dataset, stop| {
            dataset.folder_story(None, &path, stop)
        });
        Ok(story_of(&found.await?))
    }

    pub(super) async fn changes(
        self: &Arc<Self>,
        caller: &Caller,
        slot: &Arc<Slot>,
        id: u64,
        asked: Asked,
    ) -> Answer<Compared> {
        let (path, by) = (asked.path, asked.by);
        let found = self.look_back(caller, slot, by, "story changes", move |dataset, stop| {
            dataset.folder_changes(None, &path, id, stop)
        });
        Ok(page_of(&found.await?, asked.page, true))
    }

    /// Runs `f` for the owner. `what` stands in the record, without the path: names of files are sealed in an
    /// encrypted dataset, texts are not.
    async fn look_back<T: Send + 'static>(
        self: &Arc<Self>,
        caller: &Caller,
        slot: &Arc<Slot>,
        by: Option<String>,
        what: &'static str,
        f: impl FnOnce(&dyn AdminDataset, &dyn Fn() -> bool) -> Result<T> + Send + 'static,
    ) -> Answer<T> {
        if caller.door == Door::Audit {
            // Whoever comes in here is written down.
            has_record(caller, slot)?;
            self.take_page(caller, Instant::now())?;
            if !slot.dataset.recorder().is_some_and(|r| r.is_writing()) {
                return Err(caller.refuse(
                    StatusCode::SERVICE_UNAVAILABLE,
                    "record_not_written",
                    "the record cannot say now who asked, so there is no answer",
                    "Look at the disk of the record and at the server's log: journalctl -u nerofs",
                ));
            }
        }
        tracing::info!(
            target: AUDIT_TARGET, event = "folder_story_read", request_id = %caller.request_id, uid = caller.uid,
            pid = caller.pid, dataset = slot.dataset.name(), by = by.as_deref().unwrap_or_default(), what,
            "somebody looked at what changed in a folder"
        );
        let state = Arc::clone(self);
        // A person of the console is no user of the file server.
        let uid = by.is_none().then_some(caller.uid);
        let last = Instant::now() + STORY_TIME;
        let (_waits, is_gone) = EndsWithCaller::new();
        let found = self.read(caller, slot, move |dataset| {
            if let Some(record) = dataset.recorder() {
                record.note(EventKind::RecordRead, uid, by, format!("{what} path=..."));
            }
            let end = last.min(Instant::now() + SEARCH_TIME);
            let stop = || {
                Instant::now() >= end
                    || is_gone.load(Ordering::SeqCst)
                    || state.stopping.load(Ordering::SeqCst)
            };
            match f(dataset, &stop) {
                // No fault of the dataset.
                Err(e) if is_an_answer(&e) => Ok(Err(e)),
                other => other.map(Ok),
            }
        });
        found
            .await?
            .map_err(|e| explain(caller, slot.dataset.name(), &e))
    }
}

fn is_an_answer(e: &Error) -> bool {
    matches!(
        e.kind(),
        ErrorKind::NotFound
            | ErrorKind::NotADirectory
            | ErrorKind::NameTooLong
            | ErrorKind::Stale
            | ErrorKind::Unsupported
            | ErrorKind::Unavailable
    )
}

fn explain(caller: &Caller, dataset: &str, e: &Error) -> Refusal {
    match e.kind() {
        ErrorKind::Stale => caller.no_such_snapshot(dataset),
        ErrorKind::Unsupported => caller.refuse(
            StatusCode::CONFLICT,
            "no_snapshots",
            format!("dataset {dataset} keeps no snapshots, so nobody knows how it was"),
            "Only datasets with mode = \"object\" have them.",
        ),
        ErrorKind::Unavailable => caller.refuse(
            StatusCode::SERVICE_UNAVAILABLE,
            "interrupted",
            e.message(),
            "Try again in a moment.",
        ),
        _ => caller.refuse(
            StatusCode::NOT_FOUND,
            "no_such_path",
            "there is no folder at that path, neither today nor then",
            "Check the path: capital letters count, and it begins at the top of the dataset.",
        ),
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, reason = "a failure is a failed test")]
mod tests {
    use std::os::unix::fs::PermissionsExt;
    use std::time::Duration;

    use nerofs_core::config::Config;
    use nerofs_core::id::InodeId;
    use nerofs_core::principal::{AccessFlags, Principal};
    use nerofs_vfs::SetAttr;
    use serde_json::{Value, json};

    use super::super::AdminChannel;
    use super::super::my::tests::{OBJECT, call, find, write};
    use crate::NfsStack;

    #[tokio::test(flavor = "multi_thread")]
    async fn the_owner_gets_the_story_and_the_record_says_so() {
        let mode = std::fs::Permissions::from_mode(0o700);
        let dir = tempfile::Builder::new().permissions(mode).tempdir();
        let dir = dir.unwrap();
        let r = dir.path().display();
        let dataset = |name: &str, more: &str| {
            format!(
                "[[dataset]]\nname = \"{name}\"\njournal_dir = \"{r}/{name}-j\"\nmetadata_dir = \"{r}/{name}-m\"\n\
                 data_dir = \"{r}/{name}-d\"\n{more}"
            )
        };
        let text = format!(
            "config_version = 2\n[admin]\nsocket = \"{r}/a/admin.sock\"\n[audit]\ndatasets = [\"main\", \"old\"]\n\
             socket = \"{r}/r/audit.sock\"\n[[zone]]\nname = \"here\"\ntrusted = true\ncidrs = [\"127.0.0.1/32\"]\n{}{}{}",
            dataset("main", OBJECT),
            dataset("quiet", OBJECT),
            dataset("old", ""),
        );
        let config = Config::from_toml_str(&text).unwrap();
        for door in ["a", "r"] {
            std::fs::create_dir(dir.path().join(door)).unwrap();
        }
        let own = dir.path().join("own");
        std::fs::create_dir(&own).unwrap();
        let stack = NfsStack::open_with_state(&config, Some(&own)).unwrap();
        let (admin, audit) = (
            dir.path().join("a/admin.sock"),
            dir.path().join("r/audit.sock"),
        );
        let mut channel =
            AdminChannel::start(&admin, stack.admin_datasets(), stack.failed()).unwrap();
        channel.open_audit(&audit).unwrap();

        let main = stack.dataset("main").unwrap();
        let held = main.dataset();
        let ds = &*held;
        let root = Principal::root();
        let docs = ds.mkdir(&root, InodeId::ROOT, b"docs", 0o700).unwrap().ino;
        write(ds, docs, "plan", 1000, "then");
        write(ds, docs, "gone", 1000, "gone");
        let one = main.admin().create_snapshot("one").unwrap().snapshot_id;
        let two = main.admin().create_snapshot("two").unwrap().snapshot_id;
        let plan = find(ds, "docs/plan");
        let set = SetAttr {
            size: Some(1),
            ..SetAttr::default()
        };
        ds.setattr(&root, plan, set, AccessFlags::NONE).unwrap();
        ds.unlink(&root, docs, b"gone").unwrap();

        let ask = |socket: &std::path::Path, rest: &str| {
            let (socket, url) = (socket.to_owned(), format!("/v1/datasets/{rest}"));
            async move { call(&socket, "GET", &url, "").await }
        };
        let (status, story) = ask(&audit, "main/story?path=/docs&by=Ada%20B").await;
        assert_eq!(status, 200, "{story}");
        let none = json!({"new": 0, "changed": 0, "moved": 0, "gone": 0});
        let today = json!({"new": 0, "changed": 1, "moved": 0, "gone": 1});
        assert_eq!(story["today"], today);
        let moments = story["moments"].as_array().unwrap();
        let since: Vec<_> = moments.iter().map(|m| (&m["id"], &m["since"])).collect();
        let ids = [one, two].map(|id| json!(id.to_string()));
        assert_eq!(since, [(&ids[0], &Value::Null), (&ids[1], &none)]);
        let changes = format!("main/snapshots/{one}/changes?path=/");
        let (status, all) = ask(&audit, &format!("{changes}&by=Ada&change=changed")).await;
        assert_eq!(status, 200, "{all}");
        assert_eq!(all["total"], today);
        let list = all["differences"].as_array().unwrap();
        assert_eq!(list.len(), 1);
        assert_eq!(
            (&list[0]["inode"], &list[0]["then"]["path"]),
            (&json!(plan.get().to_string()), &json!("/docs/plan"))
        );
        // The administrator needs no name.
        assert_eq!(ask(&admin, &changes).await.0, 200);

        // Both are in the record, without the path.
        let record = main.admin();
        let mut told = Vec::new();
        for _ in 0..200 {
            let (_, page) = ask(&admin, "main/audit").await;
            let events = page["events"].as_array().unwrap().iter();
            let read = events.filter(|e| e["kind"] == "record_read");
            told = read
                .map(|e| format!("{} {}", e["caller"], e["text"]))
                .filter(|e| e.contains("Ada"))
                .collect();
            if told.len() == 2 {
                break;
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        told.sort();
        let want = [
            "\"Ada B\" \"story path=...\"",
            "\"Ada\" \"story changes path=...\"",
        ];
        assert_eq!(told, want);

        let refused = |code: &str| json!(code);
        for (rest, status, code) in [
            ("main/story?path=/docs", 400, "bad_request"),
            ("main/story?by=Ada", 400, "bad_request"),
            ("main/story?path=/&by=Ada&after=1", 400, "bad_request"),
            ("main/story?path=/never&by=Ada", 404, "no_such_path"),
            ("main/story?path=/docs/plan&by=Ada", 404, "no_such_path"),
            (
                "main/snapshots/99999/changes?path=/&by=Ada",
                404,
                "no_such_snapshot",
            ),
            ("quiet/story?path=/&by=Ada", 409, "not_recorded"),
            (
                "quiet/snapshots/1/changes?path=/&by=Ada",
                409,
                "not_recorded",
            ),
            ("old/story?path=/&by=Ada", 409, "no_snapshots"),
        ] {
            let (got, e) = ask(&audit, rest).await;
            assert_eq!(
                (got, &e["error"]["code"]),
                (status, &refused(code)),
                "{rest}"
            );
        }
        // No name is taken from anybody on another socket.
        assert_eq!(ask(&admin, "main/story?path=/&by=Ada").await.0, 400);
        // What an answer says about an error holds no path.
        let (_, e) = ask(&audit, "main/story?path=/secret-name&by=Ada").await;
        assert!(!e.to_string().contains("secret-name"), "{e}");
        // Nobody writes any more: no answer.
        record.recorder().unwrap().stop();
        let (status, e) = ask(&audit, "main/story?path=/docs&by=Ada").await;
        assert_eq!(
            (status, &e["error"]["code"]),
            (503, &refused("record_not_written"))
        );

        drop((held, record, main));
        assert!(channel.stop(Duration::from_secs(10)).await);
        stack.close().unwrap();
    }
}
