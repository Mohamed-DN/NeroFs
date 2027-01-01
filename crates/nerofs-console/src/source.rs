// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Mohamed-DN and NeroFS contributors
// Additional permission under AGPL-3.0 section 7: NeroFS Plugin Exception 1.0 (LICENSE-EXCEPTION.md)

//! What the server says, over its view socket: a door that shows and changes nothing. One answer serves
//! every browser for a few seconds, so many open pages ask the server as much as one.

use std::collections::{BTreeMap, BTreeSet};
use std::io;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use http_body_util::{BodyExt, Full, Limited};
use hyper::body::Bytes;
use hyper::{Method, Request, StatusCode};
use hyper_util::rt::TokioIo;
use jiff::Timestamp;
use jiff::tz::TimeZone;
use nerofs_api::{Overview, Quota, QuotaPage, Space, Subject};
use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};
use tokio::net::UnixStream;
use tokio::sync::Mutex;
use tokio::task::JoinSet;
use tokio::time::Instant;

use crate::model::{
    Alert, Backup, Backups, Dataset, Day, Keys, Made, PersonUse, Problem, Room, Severity, Share,
    Time, View, Zone,
};
use crate::store;
use crate::text::days_back;

/// How long an answer serves.
const FRESH: Duration = Duration::from_secs(5);
/// How long the server may take for everything.
const PATIENCE: Duration = Duration::from_secs(10);
/// How long it may take to say who uses how much of a dataset. That can hang with its disk, and then the alert
/// about the disk must be on the page.
const USAGE: Duration = Duration::from_secs(3);
/// Largest answer.
const MAX_ANSWER: usize = 4 * 1024 * 1024;
/// Pages of quotas for one dataset: a hundred thousand people.
const MAX_PAGES: usize = 100;
/// Days that are remembered.
const MAX_DAYS: usize = 400;
/// People that are remembered for each day; the cloth names five.
const MAX_PEOPLE: usize = 20;
/// Nights that are shown.
const NIGHTS: usize = 30;

/// Used space at the end of each day and the backups that were seen, by dataset.
#[derive(Debug, Default, Clone, PartialEq, Serialize, Deserialize)]
struct History {
    datasets: BTreeMap<String, Past>,
}

#[derive(Debug, Default, Clone, PartialEq, Serialize, Deserialize)]
struct Past {
    /// The last look at each day.
    used: Vec<(Time, u64)>,
    /// When each proven backup was made.
    proven: Vec<Time>,
    /// The first check of the backups that was seen of each day, and the newest proven one at that time.
    #[serde(default)]
    looks: Vec<(Time, Option<Time>)>,
    /// The largest users of each day.
    #[serde(default)]
    days: Vec<Day>,
}

struct Kept {
    asked: Option<Instant>,
    answer: Result<Arc<View>, String>,
    history: History,
}

/// The server, as this page knows it.
pub struct Source {
    socket: PathBuf,
    server: String,
    names: BTreeMap<u32, String>,
    zone: TimeZone,
    file: PathBuf,
    kept: Mutex<Kept>,
}

impl Source {
    /// Reads the history in `dir`.
    ///
    /// # Errors
    ///
    /// If it is there and cannot be read.
    pub fn open(
        socket: &Path,
        server: String,
        names: BTreeMap<u32, String>,
        zone: TimeZone,
        dir: &Path,
    ) -> io::Result<Self> {
        let file = dir.join("history.json");
        let history = store::read(&file)?.unwrap_or_default();
        let kept = Mutex::new(Kept {
            asked: None,
            answer: Err(String::new()),
            history,
        });
        Ok(Self {
            socket: socket.to_owned(),
            server,
            names,
            zone,
            file,
            kept,
        })
    }

    /// The name of the machine.
    #[must_use]
    pub fn server(&self) -> &str {
        &self.server
    }

    /// The people whom this page can name, and those who have files or a space, by their number, and which of these
    /// spaces are closed. Both from one look: a closed one never stands there as if it was open.
    pub async fn known(&self) -> (BTreeMap<u32, String>, BTreeSet<u32>) {
        let mut all = self.names.clone();
        let Ok(v) = self.view().await else {
            return (all, BTreeSet::new());
        };
        let people = v.datasets.iter().filter_map(|d| d.people.as_ref());
        let people = people.flatten().map(|p| (p.uid, &p.name));
        // Also a space in which nothing is yet.
        let spaces = v.spaces.iter().map(|s| (s.id, &s.name));
        // Nobody's space is that of the server.
        for (uid, name) in people.chain(spaces).filter(|(uid, _)| *uid != 0) {
            all.entry(uid).or_insert_with(|| name.clone());
        }
        let closed = v.spaces.iter().filter(|s| !s.open).map(|s| s.id);
        (all, closed.collect())
    }

    /// The server now, or why it does not answer.
    ///
    /// # Errors
    ///
    /// A sentence for the log of this page.
    pub async fn view(&self) -> Result<Arc<View>, String> {
        let mut kept = self.kept.lock().await;
        if kept.asked.is_some_and(|at| at.elapsed() < FRESH) {
            return kept.answer.clone();
        }
        let now = Timestamp::now().as_second();
        let answer = self.ask().await;
        kept.answer = answer.map(|(overview, quotas)| {
            Arc::new(self.build(overview, &quotas, &mut kept.history, now))
        });
        kept.asked = Some(Instant::now());
        kept.answer.clone()
    }

    /// Looks, and writes the history to the disk. For a clock of this process, not for browsers.
    pub async fn remember(&self) {
        if let Err(e) = self.view().await {
            tracing::warn!("{}: {e}", self.socket.display());
            return;
        }
        let history = self.kept.lock().await.history.clone();
        let file = self.file.clone();
        match tokio::task::spawn_blocking(move || store::replace(&file, &history)).await {
            Ok(Ok(())) => {}
            Ok(Err(e)) => tracing::error!("{}: {e}", self.file.display()),
            Err(e) => tracing::error!("{e}"),
        }
    }

    async fn ask(&self) -> Result<(Overview, BTreeMap<String, Vec<Quota>>), String> {
        let asked = tokio::time::timeout(PATIENCE, get::<Overview>(&self.socket, "/v1/overview"));
        let overview = asked
            .await
            .unwrap_or_else(|_| Err("the server did not answer in time".to_owned()))?;
        let mut asking = JoinSet::new();
        let mut quotas = BTreeMap::new();
        for d in overview
            .status
            .datasets
            .iter()
            .filter(|d| d.quota_accounting)
        {
            // The names in a configuration are plain (`nerofs-core`); anything else is not asked for.
            if !d
                .name
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b"-_.".contains(&b))
            {
                continue;
            }
            let (socket, name) = (self.socket.clone(), d.name.clone());
            asking.spawn(async move {
                let list = tokio::time::timeout(USAGE, quotas_of(&socket, &name)).await;
                let list = list.unwrap_or_else(|_| Err("no answer in time".to_owned()));
                (name, list)
            });
        }
        // All at once, and one dataset that cannot say who uses it does not hide the rest.
        while let Some(answer) = asking.join_next().await {
            match answer {
                Ok((name, Ok(list))) => drop(quotas.insert(name, list)),
                Ok((name, Err(e))) => tracing::warn!("usage of {name}: {e}"),
                Err(e) => tracing::error!("{e}"),
            }
        }
        Ok((overview, quotas))
    }

    fn build(
        &self,
        o: Overview,
        quotas: &BTreeMap<String, Vec<Quota>>,
        history: &mut History,
        now: Time,
    ) -> View {
        // What the owner wrote down counts before what a space is called.
        let mut names: BTreeMap<u32, String> =
            o.spaces.iter().map(|s| (s.id, s.name.clone())).collect();
        names.extend(self.names.clone());
        let datasets = o.status.datasets.into_iter().map(|d| {
            let places = o.places.iter().find(|p| p.dataset == d.name);
            let data = places.and_then(|p| p.data).or(d.space).map(room);
            let backup = places.and_then(|p| p.backup);
            let proven = backup
                .and_then(|b| b.proven_at)
                .and_then(|t| Time::try_from(t).ok());
            let past = history.datasets.entry(d.name.clone()).or_default();
            past.note(data, now, &self.zone);
            if let Some(checked) = backup.and_then(|b| Time::try_from(b.checked_at).ok()) {
                past.note_backup(proven, checked, &self.zone);
            }
            let people = quotas.get(&d.name).map(|q| Self::people(&names, q));
            if let Some(people) = &people {
                past.note_people(people, now, &self.zone);
            }
            Dataset {
                state: d.state,
                alerts: d.alerts.into_iter().map(alert).collect(),
                journal: places.and_then(|p| p.journal).map(room),
                metadata: places.and_then(|p| p.metadata).map(room),
                data,
                snapshots: places.and_then(|p| p.snapshots).unwrap_or(0),
                collects: places.and_then(|p| p.collects).unwrap_or(true),
                backup: Backup {
                    proven,
                    max_age: backup.and_then(|b| i64::try_from(b.max_age_seconds).ok()),
                    nights: past.nights(now, &self.zone),
                },
                keys: d.key_copy.as_ref().map(|k| Keys {
                    copied: match k.state.as_str() {
                        "good" => Some(true),
                        "none" | "given-up" | "failing" => Some(false),
                        _ => None,
                    },
                    root_shown: k.root_key_checked_at.is_some(),
                }),
                problems: d
                    .problems
                    .into_iter()
                    .map(|p| Problem {
                        code: p.code,
                        message: p.message,
                        next_step: p.next_step,
                    })
                    .collect(),
                counted: d.quota_accounting,
                people,
                history: past.used.clone(),
                days: past.days.clone(),
                name: d.name,
            }
        });
        View {
            server: self.server.clone(),
            now,
            started_at: Time::try_from(o.status.uptime_seconds)
                .ok()
                .and_then(|up| now.checked_sub(up))
                .filter(|t| *t > 0),
            alerts_checked_at: o.status.alerts_checked_at.filter(|t| *t > 0),
            datasets: datasets.collect(),
            backups: o.backups.map(backups),
            spaces: o.spaces,
            shares: o
                .shares
                .into_iter()
                .map(|s| Share {
                    name: s.name,
                    dataset: s.dataset,
                    path: s.path,
                    from: s
                        .zones
                        .into_iter()
                        .map(|z| Zone {
                            name: z.name,
                            addresses: z.addresses,
                            people: z
                                .neronet_uids
                                .map(|uids| uids.into_iter().map(|u| name(&names, u)).collect()),
                            port: z.port,
                        })
                        .collect(),
                    root_squash: s.root_squash,
                    all_squash: s.all_squash,
                })
                .collect(),
        }
    }

    /// Those who have files or a limit, the largest first.
    fn people(names: &BTreeMap<u32, String>, quotas: &[Quota]) -> Vec<PersonUse> {
        let mut people: Vec<PersonUse> = quotas
            .iter()
            .filter_map(|q| {
                let Subject::User(uid) = q.subject else {
                    return None;
                };
                (q.space_used.0 > 0 || q.files_used > 0 || q.space_limit.is_some()).then(|| {
                    PersonUse {
                        name: name(names, uid),
                        uid,
                        space: number(q.space_used.0),
                        limit: q.space_limit.or(q.space_default).map(|l| number(l.0)),
                        files: q.files_used,
                    }
                })
            })
            .collect();
        people.sort_by(|a, b| b.space.cmp(&a.space).then(a.uid.cmp(&b.uid)));
        people
    }
}

fn name(names: &BTreeMap<u32, String>, uid: u32) -> String {
    let known = names.get(&uid).cloned();
    known.unwrap_or_else(|| match uid {
        // The folders of the server itself.
        0 => "root".to_owned(),
        _ => uid.to_string(),
    })
}

async fn quotas_of(socket: &Path, dataset: &str) -> Result<Vec<Quota>, String> {
    let (mut all, mut after) = (Vec::new(), String::new());
    for _ in 0..MAX_PAGES {
        let page: QuotaPage = get(socket, &format!("/v1/datasets/{dataset}/quotas{after}")).await?;
        all.extend(page.quotas);
        match page.next {
            // Groups come after the users, and this page does not show them.
            Some(next @ (Subject::User(_) | Subject::Dataset)) => after = format!("?after={next}"),
            _ => return Ok(all),
        }
    }
    Err("too many people".to_owned())
}

async fn get<T: DeserializeOwned>(socket: &Path, path: &str) -> Result<T, String> {
    let (status, body) = ask(socket, Method::GET, path, Bytes::new()).await?;
    if status != StatusCode::OK {
        return Err(format!("the server answered {status} to {path}"));
    }
    serde_json::from_slice(&body).map_err(|e| format!("{path}: {e}"))
}

/// One question to a socket of the server. A `body` is JSON.
pub(crate) async fn ask(
    socket: &Path,
    method: Method,
    path: &str,
    body: Bytes,
) -> Result<(StatusCode, Bytes), String> {
    let stream = UnixStream::connect(socket)
        .await
        .map_err(|e| format!("the server is not there: {e}"))?;
    let text = |e: hyper::Error| e.to_string();
    let (mut sender, connection) = hyper::client::conn::http1::handshake(TokioIo::new(stream))
        .await
        .map_err(text)?;
    // Ends with this question, also if nobody waits for the answer any more.
    let mut running = JoinSet::new();
    running.spawn(connection);
    let request = Request::builder()
        .method(method)
        .uri(path)
        .header("host", "localhost")
        .header("content-type", "application/json")
        .body(Full::new(body))
        .map_err(|e| e.to_string())?;
    let response = sender.send_request(request).await.map_err(text)?;
    let status = response.status();
    let body = Limited::new(response.into_body(), MAX_ANSWER)
        .collect()
        .await
        .map_err(|e| e.to_string())?;
    Ok((status, body.to_bytes()))
}

fn number(n: u128) -> u64 {
    u64::try_from(n).unwrap_or(u64::MAX)
}

fn room(s: Space) -> Room {
    Room {
        total: number(s.total_bytes.0),
        free: number(s.available_bytes.0),
    }
}

fn backups(b: nerofs_api::Backups) -> Backups {
    let time = |t: u64| Time::try_from(t).ok();
    Backups {
        checked: time(b.checked_at).unwrap_or(0),
        disk: b.disk.map(room),
        nightly: b.nightly,
        next: b.next_at.and_then(time),
        unfinished: b.unfinished_since.and_then(time),
        unreadable: b.unreadable,
        older: b.older,
        made: b
            .made
            .into_iter()
            .filter_map(|m| {
                Some(Made {
                    at: time(m.made_at)?,
                    proven: m.proven_at.is_some(),
                    live: m.live,
                    size: number(m.size.0),
                    datasets: m.datasets,
                    damaged: m.damaged_files,
                    damaged_before: m.damaged_before,
                })
            })
            .collect(),
    }
}

fn alert(a: nerofs_api::Alert) -> Alert {
    let severity = match a.severity.as_str() {
        "notice" => Severity::Notice,
        "warning" => Severity::Warning,
        // Also what a newer server may say: rather too loud than not heard.
        _ => Severity::Urgent,
    };
    Alert {
        code: a.code,
        severity,
        since: a.since,
        message: a.message,
        next_step: a.next_step,
    }
}

fn date(at: Time, zone: &TimeZone) -> Option<jiff::civil::Date> {
    Timestamp::from_second(at)
        .ok()
        .map(|t| t.to_zoned_datetime(zone.clone()).date())
}

impl Past {
    fn note(&mut self, data: Option<Room>, now: Time, zone: &TimeZone) {
        if let Some(room) = data {
            match self.used.last_mut() {
                // The clock may have been wrong before; the newest look counts.
                Some(last) if last.0 >= now || date(last.0, zone) == date(now, zone) => {
                    *last = (now, room.used())
                }
                _ => self.used.push((now, room.used())),
            }
            let extra = self.used.len().saturating_sub(MAX_DAYS);
            self.used.drain(..extra);
        }
    }

    fn note_backup(&mut self, proven: Option<Time>, checked: Time, zone: &TimeZone) {
        // The clock may have been wrong before.
        self.looks.retain(|l| l.0 <= checked);
        if self.looks.last().map(|l| date(l.0, zone)) != Some(date(checked, zone)) {
            self.looks.push((checked, proven));
            let extra = self.looks.len().saturating_sub(NIGHTS + 1);
            self.looks.drain(..extra);
        }
        if let Some(at) = proven.filter(|at| !self.proven.contains(at)) {
            self.proven.push(at);
            self.proven.sort_unstable();
            let extra = self.proven.len().saturating_sub(MAX_DAYS);
            self.proven.drain(..extra);
        }
    }

    fn note_people(&mut self, people: &[PersonUse], now: Time, zone: &TimeZone) {
        let mut largest: Vec<_> = people.iter().map(|p| (p.uid, p.space)).collect();
        largest.sort_by_key(|p| (std::cmp::Reverse(p.1), p.0));
        largest.truncate(MAX_PEOPLE);
        let day = Day {
            at: now,
            people: largest,
        };
        match self.days.last_mut() {
            Some(last) if last.at >= now || date(last.at, zone) == date(now, zone) => *last = day,
            _ => self.days.push(day),
        }
        let extra = self.days.len().saturating_sub(NIGHTS);
        self.days.drain(..extra);
    }

    /// The nights of which it is known. One is missed only if a check of the backups on a later day still
    /// found an older one to be the newest: while nobody checks, or this page does not run, there may be one.
    fn nights(&self, now: Time, zone: &TimeZone) -> Vec<(Time, bool)> {
        let made: Vec<_> = self.proven.iter().filter_map(|t| date(*t, zone)).collect();
        // Without any proven backup, only the days since the first check.
        let first = self.looks.first().and_then(|l| date(l.0, zone));
        let missed: Vec<_> = self
            .looks
            .iter()
            .filter_map(|(at, newest)| {
                let after = match newest {
                    Some(t) => date(*t, zone)?,
                    None => first?.yesterday().ok()?,
                };
                Some((after, date(*at, zone)?))
            })
            .collect();
        days_back(now, zone, NIGHTS)
            .into_iter()
            .filter_map(|begins| {
                let day = date(begins, zone)?;
                let ok = made.contains(&day);
                let known = ok || missed.iter().any(|(from, to)| *from < day && day < *to);
                known.then_some((begins, ok))
            })
            .collect()
    }
}

#[cfg(test)]
mod tests {
    use nerofs_api::Bytes as Size;

    use super::*;

    const DAY: i64 = 86_400;

    fn room_of(used: u64) -> Option<Room> {
        Some(Room {
            total: 1000,
            free: 1000 - used,
        })
    }

    #[test]
    fn a_day_keeps_its_last_look_and_old_days_go() {
        let (utc, mut p) = (TimeZone::UTC, Past::default());
        p.note(room_of(1), 100, &utc);
        p.note(room_of(2), 200, &utc);
        p.note(None, DAY, &utc);
        p.note(room_of(3), DAY + 5, &utc);
        assert_eq!(p.used, [(200, 2), (DAY + 5, 3)]);
        for d in 2..500 {
            for _ in 0..2 {
                p.note(room_of(4), d * DAY, &utc);
                p.note_backup(Some(d * DAY), d * DAY, &utc);
            }
        }
        assert_eq!((p.used.len(), p.proven.len()), (MAX_DAYS, MAX_DAYS));
        // A clock that was ahead does not leave days in the future behind for ever.
        p.note(room_of(5), 499 * DAY - 7, &utc);
        assert_eq!(p.used.last(), Some(&(499 * DAY - 7, 5)));
    }

    #[test]
    fn a_day_keeps_its_largest_users() {
        let (utc, mut p) = (TimeZone::UTC, Past::default());
        let people: Vec<_> = (0..50)
            .map(|uid| PersonUse {
                name: String::new(),
                uid,
                space: u64::from(uid),
                limit: None,
                files: 0,
            })
            .collect();
        for d in 0..40 {
            p.note_people(&people[..10], d * DAY, &utc);
            p.note_people(&people, d * DAY + 9, &utc);
        }
        assert_eq!(p.days.len(), NIGHTS);
        let last = p.days.last().unwrap();
        assert_eq!((last.at, last.people.len()), (39 * DAY + 9, MAX_PEOPLE));
        assert_eq!(last.people[0], (49, 49));
        // A history of an older version has no days yet.
        let old: Past = serde_json::from_str(r#"{"used":[[1,2]],"proven":[]}"#).unwrap();
        assert!(old.days.is_empty());
    }

    #[test]
    fn a_night_is_missed_only_if_it_is_known_to_be() {
        let utc = TimeZone::UTC;
        let nights = |p: &Past, now| {
            p.nights(now, &utc)
                .into_iter()
                .map(|(t, ok)| (t / DAY, ok))
                .collect::<Vec<_>>()
        };
        let mut p = Past::default();
        assert!(nights(&p, DAY).is_empty());
        // First check on day 10; the backup it tells of was made on day 8.
        p.note_backup(Some(8 * DAY + 60), 10 * DAY + 5, &utc);
        assert_eq!(nights(&p, 10 * DAY + 9), [(8, true), (9, false)]);
        // Nobody checked on days 11 to 14. Day 15 has a new one: what was made before is not known.
        p.note_backup(Some(15 * DAY + 60), 15 * DAY + 90, &utc);
        p.note_backup(Some(15 * DAY + 60), 16 * DAY + 90, &utc);
        let known = [(8, true), (9, false), (15, true)];
        assert_eq!(
            nights(&p, 16 * DAY + 99),
            known,
            "today may still bring one"
        );
        // One that passed its check after midnight counts for the day on which it was made.
        p.note_backup(Some(15 * DAY + 60), 17 * DAY + 1, &utc);
        assert_eq!(nights(&p, 17 * DAY + 2).last(), Some(&(16, false)));
        p.note_backup(Some(16 * DAY + 86_000), 17 * DAY + 900, &utc);
        assert_eq!(nights(&p, 17 * DAY + 999).last(), Some(&(16, true)));

        // The same old check, seen again and again, says nothing about later nights.
        let mut p = Past::default();
        for _ in 0..5 {
            p.note_backup(Some(10 * DAY + 60), 10 * DAY + 900, &utc);
        }
        assert_eq!(nights(&p, 15 * DAY), [(10, true)]);

        let mut p = Past::default();
        p.note_backup(None, 10 * DAY, &utc);
        p.note_backup(None, 12 * DAY, &utc);
        assert_eq!(nights(&p, 12 * DAY + 1), [(10, false), (11, false)]);
        for d in 13..100 {
            p.note_backup(None, d * DAY, &utc);
        }
        assert_eq!(p.looks.len(), NIGHTS + 1);
        // A clock that was ahead.
        p.note_backup(None, 90 * DAY, &utc);
        assert_eq!(p.looks.last(), Some(&(90 * DAY, None)));
    }

    #[test]
    fn people_are_named_and_counted_without_groups() {
        let dir = tempfile::tempdir().unwrap();
        let names = BTreeMap::from([(1000, "Anna".to_owned())]);
        let s = Source::open(
            Path::new("/nowhere"),
            "home".into(),
            names,
            TimeZone::UTC,
            dir.path(),
        )
        .unwrap();
        let q = |subject, used, limit: Option<u128>| Quota {
            subject,
            space_used: Size(used),
            space_limit: limit.map(Size),
            files_used: 0,
            files_limit: None,
            space_default: None,
            files_default: None,
        };
        let got = Source::people(
            &s.names,
            &[
                q(Subject::Dataset, 99, None),
                q(Subject::User(0), 0, None),
                q(Subject::User(1000), 5, None),
                q(Subject::User(1001), u128::MAX, Some(7)),
                q(Subject::Group(1000), 5, None),
            ],
        );
        let got: Vec<_> = got
            .iter()
            .map(|p| (p.name.as_str(), p.space, p.limit))
            .collect();
        assert_eq!(got, [("1001", u64::MAX, Some(7)), ("Anna", 5, None)]);
    }
}
