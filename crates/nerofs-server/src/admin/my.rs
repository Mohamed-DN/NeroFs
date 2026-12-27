// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Mohamed-DN and NeroFS contributors
// Additional permission under AGPL-3.0 section 7: NeroFS Plugin Exception 1.0 (LICENSE-EXCEPTION.md)

//! Old versions for the person behind a share, on a socket of their own (`plan/phase-3/WP-3-MY-VERSIONS.md`).
//!
//! A request names a share and never a person. Whom it acts for is what the share makes of everybody who opens
//! it over the network, looked up again for each request. What is missing, what is not for that person and what
//! this socket does not answer for get one answer.

use std::collections::{HashMap, VecDeque};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, PoisonError, Weak};
use std::time::{Duration, Instant};

use hyper::StatusCode;
use nerofs_api::my::{
    BUSY, MyDay, MyDays, MyJob, MyRecover, MyShare, MyShares, MyVersion, MyVersions, NO_VERSIONS,
    NOT_THERE, TOO_MANY, TOO_OFTEN,
};
use nerofs_api::{
    ApiError, Bytes, FolderEntry, FolderPage, JobAction, JobResult, JobState, RecoveredPath, path,
};
use nerofs_core::config::{ALL_SPACES, SPACE_EXPORT_PREFIX};
use nerofs_core::principal::Principal;
use nerofs_core::rand::{OsRng, Rng};
use nerofs_core::{Error, ErrorKind, Result};
use nerofs_metadata::snapshot::SnapshotRecord;
use nerofs_nfs::SharedExports;
use nerofs_nfs::rpc::SquashPolicy;
use nerofs_vfs::vfs::{Person, RecoverRequest};
use tokio::sync::{OwnedSemaphorePermit, Semaphore};

use super::recover::{Question, kind, label, names};
use super::{
    Answer, Caller, Change, EndsWithCaller, READ_TURN, Refusal, SEARCH_TIME, Slot, State, audited,
    new_job, snapshot_id,
};
use crate::datasets::AdminDataset;
use crate::spaces::FILES;

/// Searches at the same time.
const SEARCHES: usize = 2;
/// Recoveries of one share in [`TURN_TIME`]. Each writes to the disk, and the page is on the network.
const TURNS: usize = 6;
const TURN_TIME: Duration = Duration::from_secs(3600);
/// Things that one share moves out of the bin in [`TURN_TIME`]. That writes almost nothing.
const BIN_TURNS: usize = 60;
/// Searches of one share in a minute.
const FIND_TURNS: usize = 20;
/// Questions of one share for the story of a folder in a minute. A page asks two for each day that somebody opens.
const STORY_TURNS: usize = 60;
/// Jobs that are remembered for each share.
const KEPT: usize = 16;

/// For each share, when it did something of which there is only so much in a time.
type Turns = Mutex<HashMap<String, VecDeque<Instant>>>;

/// Takes one of the `most` turns that `share` has in `time`, or says how long to wait for the next.
fn spend(
    turns: &Turns,
    share: &str,
    (most, time): (usize, Duration),
    now: Instant,
) -> std::result::Result<(), Duration> {
    let mut all = turns.lock().unwrap_or_else(PoisonError::into_inner);
    let left = |begun: Instant| time.saturating_sub(now.saturating_duration_since(begun));
    let turns = all.entry(share.to_owned()).or_default();
    turns.retain(|begun| !left(*begun).is_zero());
    match turns.front() {
        Some(first) if turns.len() >= most => Err(left(*first)),
        _ => {
            turns.push_back(now);
            Ok(())
        }
    }
}

/// What the socket answers for, and what it did.
pub(super) struct My {
    /// `versions_shares`.
    listed: Vec<String>,
    exports: Weak<SharedExports>,
    /// When the recoveries of each share began.
    turns: Turns,
    /// When each share moved something out of the bin.
    bin_turns: Turns,
    find_turns: Turns,
    /// When each share asked for the story of a folder.
    story_turns: Turns,
    /// One search at a time for each share, and few for all, so that the other questions always get their answer.
    searching: Mutex<HashMap<String, Arc<Semaphore>>>,
    searches: Arc<Semaphore>,
    /// Nobody knows how many there were before.
    since: Instant,
    jobs: Mutex<HashMap<String, VecDeque<MyJob>>>,
    /// By dataset.
    running: Mutex<HashMap<String, Running>>,
}

/// The recovery that runs in a dataset. It can take hours, and must not hold up a change to a space.
struct Running {
    share: String,
    turn: Weak<OwnedSemaphorePermit>,
    stop: Arc<AtomicBool>,
}

/// A share with the one person behind it.
struct Mine {
    share: String,
    identity: u32,
    slot: Arc<Slot>,
    person: Person,
    /// What the bridge keeps deleted files under. Only for a space: in another folder it can serve several people with
    /// one number.
    bin: Option<Vec<u8>>,
}

impl My {
    pub(super) fn new(listed: Vec<String>, exports: Weak<SharedExports>) -> Self {
        Self {
            listed,
            exports,
            turns: Mutex::default(),
            bin_turns: Mutex::default(),
            find_turns: Mutex::default(),
            story_turns: Mutex::default(),
            searching: Mutex::default(),
            searches: Arc::new(Semaphore::new(SEARCHES)),
            since: Instant::now(),
            jobs: Mutex::default(),
            running: Mutex::default(),
        }
    }

    /// Writes down that a recovery of `share` begins, and gives what ends it early.
    fn begins(
        &self,
        dataset: &str,
        share: &str,
        turn: &Arc<OwnedSemaphorePermit>,
    ) -> Arc<AtomicBool> {
        let stop = Arc::new(AtomicBool::new(false));
        let new = Running {
            share: share.to_owned(),
            turn: Arc::downgrade(turn),
            stop: Arc::clone(&stop),
        };
        let mut all = self.running.lock().unwrap_or_else(PoisonError::into_inner);
        all.insert(dataset.to_owned(), new);
        stop
    }

    /// The turn of the recovery that runs in `dataset`, for a change that may go on beside it. Nothing else begins
    /// before both are done.
    pub(super) fn turn_beside(&self, dataset: &str) -> Option<Arc<OwnedSemaphorePermit>> {
        let all = self.running.lock().unwrap_or_else(PoisonError::into_inner);
        all.get(dataset)?.turn.upgrade()
    }

    /// Ends the recovery of a share that was closed.
    pub(super) fn closed(&self, dataset: &str, share: &str) {
        let all = self.running.lock().unwrap_or_else(PoisonError::into_inner);
        if let Some(running) = all.get(dataset).filter(|r| r.share == share) {
            running.stop.store(true, Ordering::SeqCst);
        }
    }

    /// Takes one of the turns of `share`, or says how long to wait for the next.
    fn take_turn(&self, share: &str, now: Instant) -> std::result::Result<(), Duration> {
        // As if all had been used right before the start.
        let wait = TURN_TIME.saturating_sub(now.saturating_duration_since(self.since));
        if !wait.is_zero() {
            return Err(wait);
        }
        spend(&self.turns, share, (TURNS, TURN_TIME), now)
    }

    fn search_of(&self, share: &str) -> Arc<Semaphore> {
        let mut all = self
            .searching
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        let new = || Arc::new(Semaphore::new(1));
        Arc::clone(all.entry(share.to_owned()).or_insert_with(new))
    }

    fn set_job(&self, share: &str, job: MyJob) {
        let mut all = self.jobs.lock().unwrap_or_else(PoisonError::into_inner);
        let jobs = all.entry(share.to_owned()).or_default();
        jobs.retain(|old| old.id != job.id);
        if jobs.len() == KEPT {
            jobs.pop_front();
        }
        jobs.push_back(job);
    }

    fn job(&self, share: &str, id: &str) -> Option<MyJob> {
        let all = self.jobs.lock().unwrap_or_else(PoisonError::into_inner);
        all.get(share)?.iter().find(|job| job.id == id).cloned()
    }

    fn lists(&self, share: &str, is_space: bool) -> bool {
        let wanted = if is_space { ALL_SPACES } else { share };
        self.listed.iter().any(|name| name == wanted)
    }
}

/// Whether there is exactly one person behind a share with this policy, among the policies of `all` shares:
/// everybody who opens it is them, and no other share turns people into them. A share without `all_squash` in the same
/// dataset still lets its clients say that they are this uid, as it does for every uid.
fn one_person<'a>(policy: &SquashPolicy, all: impl Iterator<Item = &'a SquashPolicy>) -> bool {
    policy.all_squash
        && policy.anon_uid != 0
        && policy.anon_gid != 0
        && all.filter(|p| p.anon_uid == policy.anon_uid).count() == 1
}

fn day(snapshot: &SnapshotRecord) -> MyDay {
    MyDay {
        id: snapshot.snapshot_id.to_string(),
        taken_at: snapshot.created.secs(),
    }
}

pub(super) fn not_there(caller: &Caller) -> Refusal {
    caller.refuse(
        StatusCode::NOT_FOUND,
        NOT_THERE,
        "there is nothing here with that name for you",
        "Go back to the list and choose again: it may have changed.",
    )
}

/// What an error means for the person. No name of a dataset, no command and no file that they did not name.
fn explain(caller: &Caller, e: &Error) -> Refusal {
    match e.kind() {
        ErrorKind::NotFound
        | ErrorKind::NotADirectory
        | ErrorKind::Stale
        | ErrorKind::PermissionDenied => not_there(caller),
        ErrorKind::Unsupported => caller.refuse(
            StatusCode::CONFLICT,
            NO_VERSIONS,
            "this folder keeps no old versions",
            "Whoever looks after the server can tell you what is backed up.",
        ),
        ErrorKind::InvalidArgument => caller.refuse(
            StatusCode::CONFLICT,
            "refused",
            e.message(),
            "Nothing was changed.",
        ),
        ErrorKind::QuotaExceeded => caller.refuse(
            StatusCode::CONFLICT,
            "over_quota",
            "you have no room left for the copy; nothing was brought back",
            "Delete something that you do not need, or bring back less at a time.",
        ),
        ErrorKind::NoSpace => caller.refuse(
            StatusCode::INSUFFICIENT_STORAGE,
            "no_space",
            "the server has no room for the copy; nothing was brought back",
            "Tell whoever looks after the server, or bring back less at a time.",
        ),
        ErrorKind::Corrupt => caller.refuse(
            StatusCode::INTERNAL_SERVER_ERROR,
            "damaged",
            "one of the files is damaged in this version; nothing was brought back",
            "Try another version, or one file at a time. Tell whoever looks after the server.",
        ),
        ErrorKind::Unavailable => caller.refuse(
            StatusCode::SERVICE_UNAVAILABLE,
            "interrupted",
            e.message(),
            "Try again in a moment.",
        ),
        ErrorKind::ReadOnly => caller.refuse(
            StatusCode::CONFLICT,
            "read_only",
            "the server cannot write here now; nothing was brought back",
            "Tell whoever looks after the server.",
        ),
        // The log has the reason, under the number of the request.
        _ => caller.refuse(
            StatusCode::INTERNAL_SERVER_ERROR,
            "failed",
            "something went wrong on the server",
            "Tell whoever looks after the server, with the number of this request.",
        ),
    }
}

fn busy(caller: &Caller) -> Refusal {
    caller.refuse(
        StatusCode::CONFLICT,
        BUSY,
        "the server is busy with other work on these files",
        "Try again in a few minutes.",
    )
}

/// Nobody can guess one.
fn random_id() -> Result<String> {
    Ok(format!(
        "{:016x}{:016x}",
        OsRng.next_u64()?,
        OsRng.next_u64()?
    ))
}

fn too_often(caller: &Caller, wait: Duration) -> Refusal {
    let seconds = wait.as_secs() + 1;
    caller.refuse(
        StatusCode::TOO_MANY_REQUESTS,
        TOO_OFTEN,
        "too many searches in a short time",
        format!("Try again in {seconds} seconds."),
    )
}

impl State {
    /// Work that looks at much, for one person who waits for it: one at a time for each share, few in the server, and
    /// so many of `turns` in a minute. `f` can ask whether it is time to stop.
    async fn search_mine<T: Send + 'static>(
        self: &Arc<Self>,
        caller: &Caller,
        share: &str,
        turns: impl FnOnce(&My) -> (&Turns, usize),
        f: impl FnOnce(&Mine, &dyn Fn() -> bool) -> Result<T> + Send + 'static,
    ) -> Answer<T> {
        let mine = self.mine(caller, share)?;
        let my = self.my(caller)?;
        let own = my.search_of(&mine.share).try_acquire_owned();
        let own = own.map_err(|_| busy(caller))?;
        let (turns, most) = turns(my);
        let few = (most, Duration::from_secs(60));
        spend(turns, &mine.share, few, Instant::now()).map_err(|wait| too_often(caller, wait))?;
        let turn = tokio::time::timeout(READ_TURN, Arc::clone(&my.searches).acquire_owned()).await;
        let Ok(Ok(turn)) = turn else {
            return Err(busy(caller));
        };
        let permit = self.work_permit(caller)?;
        let state = Arc::clone(self);
        let (_waits, is_gone) = EndsWithCaller::new();
        let done = tokio::task::spawn_blocking(move || {
            let _held = (own, turn, permit);
            let end = Instant::now() + SEARCH_TIME;
            let stop = || {
                Instant::now() >= end
                    || is_gone.load(Ordering::SeqCst)
                    || state.stopping.load(Ordering::SeqCst)
            };
            f(&mine, &stop)
        });
        super::flatten(done.await.ok()).map_err(|e| {
            let (status, error) = explain(caller, &e);
            if status.is_server_error() {
                tracing::warn!(request_id = %caller.request_id, error = %e, "search in old versions");
            }
            (status, error)
        })
    }

    fn my(&self, caller: &Caller) -> Answer<&My> {
        self.my.get().ok_or_else(|| caller.stopping())
    }

    /// The shares that the socket answers for now.
    fn all_mine(&self, my: &My) -> Vec<Mine> {
        let Some(exports) = my.exports.upgrade() else {
            return Vec::new();
        };
        let table = exports.load();
        let all = table.exports();
        // With [spaces], the configuration lets no other share begin like that.
        let has_spaces = self.spaces_dataset.get().is_some();
        let mine = all.iter().filter_map(|e| {
            let is_space = has_spaces && e.name.starts_with(SPACE_EXPORT_PREFIX);
            if !my.lists(&e.name, is_space) || !one_person(&e.policy, all.iter().map(|e| &e.policy))
            {
                return None;
            }
            let id = e.dataset.id();
            let slot = self.slots.iter().find(|s| s.dataset.id() == id)?;
            // What a person has of a space is the files in it.
            let inside = is_space.then_some(FILES);
            let top = e.components.iter().map(String::as_str).chain(inside);
            let top = top.map(|name| name.as_bytes().to_vec()).collect();
            let bin = e.components.last().filter(|_| is_space);
            let bin = bin.map(|name| name.as_bytes().to_vec());
            let who = Principal::new(e.policy.anon_uid, e.policy.anon_gid, &[]).ok()?;
            Some(Mine {
                share: e.name.clone(),
                identity: e.policy.anon_uid,
                slot: Arc::clone(slot),
                person: Person::new(who, top).ok()?,
                bin,
            })
        });
        mine.collect()
    }

    fn mine(&self, caller: &Caller, share: &str) -> Answer<Mine> {
        let mut all = self.all_mine(self.my(caller)?).into_iter();
        all.find(|m| m.share == share)
            .ok_or_else(|| not_there(caller))
    }

    /// As [`State::read`], with errors told to the person.
    async fn read_mine<T: Send + 'static>(
        &self,
        caller: &Caller,
        mine: &Mine,
        f: impl FnOnce(&dyn AdminDataset, &Person) -> Result<T> + Send + 'static,
    ) -> Answer<T> {
        let person = mine.person.clone();
        // Outside the closure, because `read` would tell it to the administrator.
        let done = self.read(caller, &mine.slot, move |dataset| Ok(f(dataset, &person)));
        let done = done.await.map_err(|(status, error)| {
            tracing::warn!(request_id = %caller.request_id, code = %error.code, message = %error.message, "old versions");
            if status == StatusCode::SERVICE_UNAVAILABLE {
                busy(caller)
            } else {
                explain(caller, &super::panicked())
            }
        })?;
        done.map_err(|e| {
            let (status, error) = explain(caller, &e);
            if status.is_server_error() {
                tracing::warn!(request_id = %caller.request_id, error = %e, "old versions");
            }
            (status, error)
        })
    }

    pub(super) async fn my_shares(&self, caller: &Caller) -> Answer<MyShares> {
        let mut shares = Vec::new();
        let mut keeps = HashMap::new();
        for mine in self.all_mine(self.my(caller)?) {
            let id = mine.slot.dataset.id();
            let keeps_versions = match keeps.get(&id) {
                Some(known) => *known,
                None => {
                    let asked = |d: &dyn AdminDataset, _: &Person| d.keeps_snapshots();
                    let known = self.read_mine(caller, &mine, asked).await?;
                    keeps.insert(id, known);
                    known
                }
            };
            shares.push(MyShare {
                name: mine.share,
                identity: mine.identity,
                keeps_versions,
            });
        }
        Ok(MyShares { shares })
    }

    pub(super) async fn my_days(&self, caller: &Caller, share: &str) -> Answer<MyDays> {
        let mine = self.mine(caller, share)?;
        let days = self.read_mine(caller, &mine, |d, who| d.days_for(who));
        Ok(MyDays {
            days: days.await?.iter().map(day).collect(),
        })
    }

    pub(super) async fn my_folder(
        &self,
        caller: &Caller,
        share: &str,
        id: &str,
        asked: Question,
    ) -> Answer<FolderPage> {
        let mine = self.mine(caller, share)?;
        let id = snapshot_id(caller, id)?;
        let page = self.read_mine(caller, &mine, move |d, who| {
            d.folder_for(who, id, &asked.path, asked.after, asked.limit)
        });
        let (entries, next) = page.await?;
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

    pub(super) async fn my_versions(
        &self,
        caller: &Caller,
        share: &str,
        asked: Question,
    ) -> Answer<MyVersions> {
        let mine = self.mine(caller, share)?;
        let found = self.read_mine(caller, &mine, move |d, who| {
            d.versions_for(who, &asked.path)
        });
        let found = found.await?;
        let versions = found.iter().map(|v| MyVersion {
            kind: kind(v.attr.file_type),
            size: Bytes(u128::from(v.attr.size)),
            changed_at: v.attr.mtime.secs(),
            newest: day(&v.newest),
            oldest: day(&v.oldest),
            current: v.current,
        });
        Ok(MyVersions {
            versions: versions.collect(),
        })
    }

    pub(super) fn my_job(&self, caller: &Caller, share: &str, id: &str) -> Answer<MyJob> {
        let mine = self.mine(caller, share)?;
        let job = self.my(caller)?.job(&mine.share, id);
        job.ok_or_else(|| not_there(caller))
    }

    pub(super) async fn my_recover(
        self: &Arc<Self>,
        caller: &Caller,
        share: &str,
        id: &str,
        wanted: MyRecover,
    ) -> Answer<MyJob> {
        let mine = self.mine(caller, share)?;
        let id = snapshot_id(caller, id)?;
        let from = names(caller, &wanted.path)?;
        let days = self.read_mine(caller, &mine, |d, who| d.days_for(who));
        let days = days.await?;
        let found = days.iter().find(|s| s.snapshot_id == id);
        let label = label(found.ok_or_else(|| not_there(caller))?);
        let job_id = random_id().map_err(|e| explain(caller, &e))?;
        let my = self.my(caller)?;
        let theirs = Self::busy_permit(caller, &mine.slot).map_err(|_| busy(caller))?;
        let permit = self.work_permit(caller)?;
        my.take_turn(&mine.share, Instant::now()).map_err(|wait| {
            let minutes = wait.as_secs().div_ceil(60).max(1);
            caller.refuse(
                StatusCode::TOO_MANY_REQUESTS,
                TOO_MANY,
                format!("{TURNS} things an hour can be brought back, also counting those before the server started"),
                format!("Try again in {minutes} minutes."),
            )
        })?;
        let mut job = MyJob {
            id: job_id,
            state: JobState::Running,
            result: None,
            error: None,
        };
        let theirs = Arc::new(theirs);
        let closed = my.begins(mine.slot.dataset.name(), &mine.share, &theirs);
        // Closed since the beginning of this call: nobody would have ended it.
        self.mine(caller, &mine.share)?;
        my.set_job(&mine.share, job.clone());
        // For the administrator, who sees that something runs and not what.
        let mut shown = new_job(caller, JobAction::SnapshotRecover);
        mine.slot.set_job(shown.clone());
        let change = Change {
            action: "my_recover",
            subject: mine.share.clone(),
            values: format!("id={id} path={}", path::encode(&from)),
        };
        let (state, who, answer) = (Arc::clone(self), caller.clone(), job.clone());
        tokio::task::spawn_blocking(move || {
            let dataset = mine.slot.dataset.as_ref();
            let request = RecoverRequest {
                snapshot: id,
                path: &from,
                to: None,
                label: &label,
            };
            let stop = || state.stopping.load(Ordering::SeqCst) || closed.load(Ordering::SeqCst);
            let done = audited(&who, Some(dataset), &change, || {
                dataset.recover_for(&mine.person, request, &stop)
            });
            match done {
                Ok(done) => {
                    let folder = &from[..from.len().saturating_sub(1)];
                    job.state = JobState::Done;
                    job.result = Some(RecoveredPath {
                        path: path::encode(&[folder, &[done.name]].concat()),
                        files: done.files,
                        folders: done.folders,
                        bytes: Bytes(u128::from(done.bytes)),
                        left_out: done.left_out,
                        owner_only: done.owner_only,
                    });
                    shown.state = JobState::Done;
                    shown.result = Some(JobResult {
                        changed: true,
                        ..JobResult::default()
                    });
                }
                Err(e) => {
                    let error: ApiError = explain(&who, &e).1;
                    job.state = JobState::Failed;
                    job.error = Some(error.clone());
                    shown.state = JobState::Failed;
                    shown.error = Some(error);
                }
            }
            if let Some(my) = state.my.get() {
                my.set_job(&mine.share, job);
            }
            mine.slot.set_job(shown);
            // Last: whoever finds the dataset free also finds the result.
            drop((theirs, permit));
        });
        Ok(answer)
    }
}

mod find;
mod story;

#[cfg(test)]
#[allow(clippy::unwrap_used, reason = "a failure is a failed test")]
pub(super) mod tests {
    use std::collections::HashSet;
    use std::os::unix::fs::PermissionsExt;
    use std::path::Path;

    use nerofs_core::config::Config;
    use nerofs_core::durability::Durability;
    use nerofs_core::id::InodeId;
    use nerofs_core::principal::AccessFlags;
    use nerofs_nfs::Dataset;
    use nerofs_vfs::SetAttr;
    use serde_json::{Value, json};
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::UnixStream;

    use super::super::AdminChannel;
    use super::*;
    use crate::NfsStack;

    #[test]
    fn turns_are_used_up_at_the_start_and_come_back_one_by_one() {
        let mut my = My::new(Vec::new(), Weak::new());
        let start = my.since;
        let at = |minutes: u64| start + Duration::from_secs(60 * minutes);
        let minutes = |n: u64| Err(Duration::from_secs(60 * n));
        assert_eq!(my.take_turn("a", at(0)), minutes(60));
        assert_eq!(my.take_turn("a", at(59)), minutes(1));
        for n in 60..66 {
            assert_eq!(my.take_turn("a", at(n)), Ok(()));
        }
        assert_eq!(my.take_turn("a", at(70)), minutes(50));
        // Those that were refused do not count, and each share has its own.
        assert_eq!(my.take_turn("b", at(70)), Ok(()));
        assert_eq!(my.take_turn("a", at(120)), Ok(()));
        assert_eq!(my.take_turn("a", at(120)), minutes(1));
        my.since = at(200);
        assert_eq!(my.take_turn("a", at(200)), minutes(60));
    }

    #[test]
    fn a_job_is_for_its_share_only() {
        let my = My::new(Vec::new(), Weak::new());
        let job = |id: &str| MyJob {
            id: id.to_owned(),
            state: JobState::Running,
            result: None,
            error: None,
        };
        my.set_job("a", job("1"));
        assert_eq!(my.job("a", "1"), Some(job("1")));
        assert_eq!(my.job("b", "1"), None);
        for n in 2..=KEPT + 1 {
            my.set_job("a", job(&n.to_string()));
        }
        assert_eq!(my.job("a", "1"), None);
        assert_ne!(my.job("a", "2"), None);
        let ids: HashSet<_> = (0..100).map(|_| random_id().unwrap()).collect();
        assert_eq!(
            (ids.len(), ids.iter().all(|id| id.len() == 32)),
            (100, true)
        );
    }

    /// One request; the status and the body as JSON.
    pub(in crate::admin) async fn call(
        socket: &Path,
        method: &str,
        path: &str,
        body: &str,
    ) -> (u16, Value) {
        let mut stream = UnixStream::connect(socket).await.unwrap();
        let length = body.len();
        let request = format!(
            "{method} {path} HTTP/1.1\r\nHost: x\r\nContent-Length: {length}\r\n\r\n{body}"
        );
        stream.write_all(request.as_bytes()).await.unwrap();
        let mut answer = String::new();
        stream.read_to_string(&mut answer).await.unwrap();
        let status = answer.split(' ').nth(1).unwrap().parse().unwrap();
        let (_, body) = answer.split_once("\r\n\r\n").unwrap();
        (status, serde_json::from_str(body).unwrap())
    }

    /// Brings `path` back and waits for the end.
    async fn back(socket: &Path, share: &str, day: &str, path: &str) -> Value {
        let body = json!({ "path": path }).to_string();
        let url = format!("/v1/my/{share}/days/{day}/recover");
        let (status, mut job) = call(socket, "POST", &url, &body).await;
        assert_eq!(status, 202, "{job}");
        let url = format!(
            "/v1/my/{share}/jobs/{}",
            job["id"].as_str().unwrap().to_owned()
        );
        while job["state"] == "running" {
            tokio::time::sleep(Duration::from_millis(5)).await;
            job = call(socket, "GET", &url, "").await.1;
        }
        job
    }

    pub(in crate::admin) fn write(
        ds: &dyn Dataset,
        dir: InodeId,
        name: &str,
        uid: u32,
        text: &str,
    ) {
        let root = Principal::root();
        let f = ds.create(&root, dir, name.as_bytes(), 0o600).unwrap().ino;
        ds.write(
            &root,
            f,
            0,
            text.as_bytes(),
            Durability::LocalDurable,
            AccessFlags::NONE,
        )
        .unwrap();
        own(ds, f, uid);
    }

    pub(super) fn own(ds: &dyn Dataset, ino: InodeId, uid: u32) {
        let set = SetAttr {
            uid: Some(uid),
            gid: Some(uid),
            ..SetAttr::default()
        };
        ds.setattr(&Principal::root(), ino, set, AccessFlags::NONE)
            .unwrap();
    }

    pub(in crate::admin) fn find(ds: &dyn Dataset, path: &str) -> InodeId {
        path.split('/').fold(InodeId::ROOT, |dir, name| {
            ds.lookup(&Principal::root(), dir, name.as_bytes())
                .unwrap()
                .ino
        })
    }

    pub(in crate::admin) const OBJECT: &str =
        "mode = \"object\"\nlocal_capacity_gib = 1\nencryption = false\n";
    pub(super) const SPACE: &str = "space-1900000000";

    #[tokio::test(flavor = "multi_thread")]
    async fn each_share_shows_its_person_their_own_and_nothing_else() {
        let private = || {
            let mode = std::fs::Permissions::from_mode(0o700);
            tempfile::Builder::new()
                .permissions(mode)
                .tempdir()
                .unwrap()
        };
        let (dir, door) = (private(), private());
        let (r, d) = (dir.path().display(), door.path().display());
        let dataset = |name: &str, mode: &str| {
            format!(
                "[[dataset]]\nname = \"{name}\"\njournal_dir = \"{r}/{name}-j\"\nmetadata_dir = \"{r}/{name}-m\"\n\
                 data_dir = \"{r}/{name}-d\"\n{mode}"
            )
        };
        let export = |name: &str, dataset: &str, more: &str| {
            format!(
                "[[export]]\nname = \"{name}\"\ndataset = \"{dataset}\"\nzones = [\"here\"]\n{more}\n"
            )
        };
        let text = [
            &format!(
                "config_version = 2\n[admin]\nsocket = \"{r}/admin.sock\"\nversions_socket = \"{d}/my.sock\"\n\
                 versions_shares = [\"spaces\", \"plain\", \"carla\"]\n\
                 [[zone]]\nname = \"here\"\ntrusted = true\ncidrs = [\"127.0.0.1/32\"]\n"
            ),
            &dataset("people", OBJECT),
            &dataset("other", OBJECT),
            &dataset("old", ""),
            "[spaces]\ndataset = \"people\"\nzones = [\"here\"]\nmax_spaces = 5\nmax_space_gib = 1\nmax_total_gib = 5\n",
            &export("plain", "old", "all_squash = true\nanon_uid = 1500"),
            &export(
                "carla",
                "other",
                "path = \"/home/carla\"\nall_squash = true\nanon_uid = 1600\nanon_gid = 1600",
            ),
            // Not listed.
            &export("everything", "other", ""),
        ]
        .concat();
        let config = Config::from_toml_str(&text).unwrap();
        let stack = NfsStack::open(&config).unwrap();
        let admin = config.admin.clone().unwrap();
        let socket = admin.versions_socket.unwrap();
        let mut channel =
            AdminChannel::start(&admin.socket, stack.admin_datasets(), stack.failed()).unwrap();
        channel.publish_spaces("people", stack.spaces());

        let spaces = stack.spaces().unwrap();
        spaces.create("anna", 1 << 30, false).unwrap();
        spaces.create("bruno", 1 << 30, false).unwrap();
        let people = stack.dataset("people").unwrap();
        let ds = people.dataset();
        let (anna, bruno) = (1_900_000_000, 1_900_000_001);
        let files = find(&*ds, "open/anna/files");
        write(&*ds, files, "a b.txt", anna, "hers");
        write(&*ds, files, "his", bruno, "his");
        let his_files = find(&*ds, "open/bruno/files");
        write(&*ds, his_files, "secret", bruno, "his");
        write(&*ds, his_files, "film", bruno, "");
        let film = find(&*ds, "open/bruno/files/film");
        for n in 0_u64..48 {
            let piece: Vec<u8> = (0_u64..1 << 17)
                .flat_map(|i| ((i + (n << 17)).wrapping_mul(0x9e37_79b9_7f4a_7c15)).to_le_bytes())
                .collect();
            ds.write(
                &Principal::root(),
                film,
                n << 20,
                &piece,
                Durability::LocalDurable,
                AccessFlags::NONE,
            )
            .unwrap();
        }
        let id = people.admin().create_snapshot("one").unwrap().snapshot_id;
        let day = id.to_string();

        // The first hour after the start is over.
        let mut my = My::new(admin.versions_shares, stack.exports());
        my.since = Instant::now().checked_sub(TURN_TIME).unwrap();
        assert!(channel.state.my.set(my).is_ok());
        channel
            .open_versions(&socket, Vec::new(), Weak::new())
            .unwrap();
        let mode = std::fs::metadata(&socket).unwrap().permissions().mode();
        assert_eq!(mode & 0o777, 0o660);

        let share = |name: &str, identity: u32, keeps_versions: bool| MyShare {
            name: name.to_owned(),
            identity,
            keeps_versions,
        };
        let (status, all) = call(&socket, "GET", "/v1/my", "").await;
        let mut all: MyShares = serde_json::from_value(all).unwrap();
        all.shares.sort_by(|a, b| a.name.cmp(&b.name));
        let wanted = [
            share("carla", 1600, true),
            share("plain", 1500, false),
            share(SPACE, anna, true),
            share("space-1900000001", bruno, true),
        ];
        assert_eq!((status, &all.shares[..]), (200, &wanted[..]));

        let days = format!("/v1/my/{SPACE}/days");
        let (_, list) = call(&socket, "GET", &days, "").await;
        assert_eq!(list["days"].as_array().unwrap().len(), 1);
        assert_eq!(list["days"][0]["id"], json!(day));
        let folder = format!("{days}/{day}/folder?path=/");
        let (_, page) = call(&socket, "GET", &folder, "").await;
        assert_eq!(page["entries"].as_array().unwrap().len(), 1);
        assert_eq!(page["entries"][0]["name"], "a%20b.txt");
        let versions = format!("/v1/my/{SPACE}/versions?path=/a%20b.txt");
        let (_, list) = call(&socket, "GET", &versions, "").await;
        assert_eq!(list["versions"][0]["newest"]["id"], json!(day));
        assert_eq!(list["versions"][0]["current"], true);

        let job = back(&socket, SPACE, &day, "/a%20b.txt").await;
        assert_eq!(job["state"], "done", "{job}");
        let made = job["result"]["path"].as_str().unwrap();
        assert!(made.starts_with("/a%20b%20%28"), "{made}");
        assert_eq!(
            ds.readdir(&Principal::root(), files, 0, 0, 10)
                .unwrap()
                .entries
                .len(),
            3
        );

        // One answer, whether it is not there, not hers, not listed, or a day of nobody.
        let nothing = |answer: (u16, Value)| {
            let error = &answer.1["error"];
            let told = (error["message"].clone(), error["next_step"].clone());
            assert_eq!(
                (answer.0, &error["code"]),
                (404, &json!(NOT_THERE)),
                "{answer:?}"
            );
            told
        };
        let mut told = Vec::new();
        for url in [
            format!("{days}/{day}/folder?path=/never"),
            format!("{days}/{day}/folder?path=/his"),
            format!("{days}/99/folder?path=/"),
            "/v1/my/everything/days".to_owned(),
            "/v1/my/never/days".to_owned(),
            "/v1/my/spaces/days".to_owned(),
            "/v1/my/space-1900000009/days".to_owned(),
            "/v1/my//days".to_owned(),
            format!("/v1/my/{SPACE}/jobs/1"),
            // Of another share.
            format!(
                "/v1/my/space-1900000001/jobs/{}",
                job["id"].as_str().unwrap()
            ),
            format!("/v1/my/{SPACE}"),
        ] {
            told.push(nothing(call(&socket, "GET", &url, "").await));
        }
        let post = format!("{days}/99/recover");
        told.push(nothing(
            call(&socket, "POST", &post, "{\"path\":\"/his\"}").await,
        ));
        told.dedup();
        assert_eq!(told.len(), 1, "{told:?}");
        for hidden in ["/never", "/his"] {
            let job = back(&socket, SPACE, &day, hidden).await;
            assert_eq!(job["state"], "failed");
            assert_eq!(job["error"]["code"], NOT_THERE);
            assert_eq!(job["error"]["message"], told[0].0);
        }
        let url = format!("/v1/my/{SPACE}/versions?path=/his");
        assert_eq!(
            call(&socket, "GET", &url, "").await.1["versions"],
            json!([])
        );

        // No way out of the share, by any spelling.
        for bad in ["..", "../../bruno/files", "%2e%2e", "a%2F..%2Fb"] {
            let url = format!("{days}/{day}/folder?path={bad}");
            assert_eq!(call(&socket, "GET", &url, "").await.0, 400, "{bad}");
        }
        // Nothing else, whatever the method.
        for (method, url) in [
            ("GET", "/v1/status"),
            ("GET", "/v1/overview"),
            ("GET", "/v1/spaces"),
            ("POST", "/v1/datasets/people/snapshots"),
            ("DELETE", "/v1/datasets/people/snapshots/1"),
            ("GET", "/v1/datasets/people/versions?path=/"),
        ] {
            assert_eq!(call(&socket, method, url, "{}").await.0, 403, "{url}");
        }
        assert_eq!(call(&socket, "DELETE", &days, "").await.0, 405);
        // And nobody else answers for this.
        assert_eq!(call(&admin.socket, "GET", "/v1/my", "").await.0, 404);

        let (status, none) = call(&socket, "GET", "/v1/my/plain/days", "").await;
        assert_eq!((status, &none["error"]["code"]), (409, &json!(NO_VERSIONS)));

        // Three were used; each share has six.
        for _ in 0..3 {
            back(&socket, SPACE, &day, "/never").await;
        }
        let post = format!("{days}/{day}/recover");
        let (status, full) = call(&socket, "POST", &post, "{\"path\":\"/x\"}").await;
        assert_eq!((status, &full["error"]["code"]), (429, &json!(TOO_MANY)));
        assert!(
            full["error"]["next_step"]
                .as_str()
                .unwrap()
                .contains("60 minutes")
        );
        let his = back(&socket, "space-1900000001", &day, "/secret").await;
        assert_eq!(his["state"], "done", "{his}");
        // The administrator sees that it ran, and no name.
        let (_, seen) = call(&admin.socket, "GET", "/v1/status", "").await;
        let people_now = &seen["datasets"].as_array().unwrap()[0];
        assert_eq!(people_now["last_job"]["action"], "snapshot_recover");
        assert!(!seen.to_string().contains("secret"), "{seen}");

        // Bringing back something large does not hold up the closing of the space, nor changes to others.
        let post = format!("/v1/my/space-1900000001/days/{day}/recover");
        let (status, job) = call(&socket, "POST", &post, "{\"path\":\"/film\"}").await;
        assert_eq!(status, 202, "{job}");
        let new = "{\"name\":\"dora\",\"space_limit\":\"1073741824\"}";
        let (status, dora) = call(&admin.socket, "POST", "/v1/spaces", new).await;
        assert_eq!((status, &dora["changed"]), (200, &json!(true)), "{dora}");
        // Another change of the dataset waits as before.
        let snapshots = "/v1/datasets/people/snapshots";
        let (status, _) = call(&admin.socket, "POST", snapshots, "{\"name\":\"two\"}").await;
        assert_eq!(status, 409);
        let close = "/v1/spaces/bruno/close";
        let (status, closed) = call(&admin.socket, "POST", close, "{}").await;
        assert_eq!((status, &closed["space"]["open"]), (200, &json!(false)));
        let turn = channel.state.my.get().unwrap();
        while turn.turn_beside("people").is_some() {
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
        let (_, seen) = call(&admin.socket, "GET", "/v1/status", "").await;
        let last = &seen["datasets"].as_array().unwrap()[0]["last_job"];
        assert_eq!(last["error"]["code"], "interrupted", "{last}");
        // A closed space is gone at once, and its number never comes back.
        spaces.close("anna", None, false).unwrap();
        spaces.create("anna", 1 << 30, true).unwrap();
        nothing(call(&socket, "GET", &days, "").await);
        let (_, new) = call(&socket, "GET", "/v1/my/space-1900000002/days", "").await;
        assert_eq!(new["days"], json!([]));
        nothing(
            call(
                &socket,
                "GET",
                "/v1/my/space-1900000002/days/1/folder?path=/",
                "",
            )
            .await,
        );

        assert!(channel.stop(Duration::from_secs(10)).await);
        assert!(!socket.exists());
        drop((ds, spaces));
        stack.close().unwrap();
    }

    #[test]
    fn a_share_with_two_people_is_nobodys_own() {
        let policy = |uid, gid, all_squash| SquashPolicy {
            root_squash: true,
            all_squash,
            anon_uid: uid,
            anon_gid: gid,
        };
        for (first, second, good) in [
            (policy(7, 7, true), policy(8, 7, true), true),
            (policy(7, 7, true), policy(7, 9, true), false),
            (policy(7, 7, true), policy(7, 9, false), false),
            (policy(7, 7, false), policy(8, 8, true), false),
            (policy(0, 7, true), policy(8, 8, true), false),
            (policy(7, 0, true), policy(8, 8, true), false),
        ] {
            assert_eq!(one_person(&first, [&first, &second].into_iter()), good);
        }
    }
}
