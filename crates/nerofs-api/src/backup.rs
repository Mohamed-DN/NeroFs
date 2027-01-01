// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Mohamed-DN and NeroFS contributors
// Additional permission under AGPL-3.0 section 7: NeroFS Plugin Exception 1.0 (LICENSE-EXCEPTION.md)

//! The note that `nerofs-backup status --note` leaves for the server (`plan/phase-3/ALERTS.md`, section 4).
//!
//! The tool runs as root and sees the backup disk; the server does not. The note has times, numbers and
//! names of datasets only, and the server never shows a text from it: of the names, only those that it knows.

use std::collections::{BTreeMap, BTreeSet};

use serde::Deserialize;

use crate::{BackupMade, Backups, Bytes, Space};

/// So many backups are passed on, the newest ones.
pub const MAX_BACKUPS: usize = 60;

/// Largest note that is read. A dataset takes about 150 bytes, and as much again for each backup.
pub const MAX_NOTE_BYTES: usize = 256 * 1024;

/// What the last check of the backups found. Times are in seconds since 1970, and 0 means none.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
pub struct BackupNote {
    version: u32,
    /// When it was made.
    pub checked: u64,
    /// How old the newest proven backup may be, in seconds.
    pub max_age: u64,
    /// The datasets that the newest backup could not save; `None` if the backups could not be looked at.
    pub left_out: Option<BTreeSet<String>>,
    /// Every dataset that is in a backup.
    pub datasets: BTreeMap<String, BackedUp>,
    /// Room on the backup disk; `None` if it was not there, and from an older tool.
    #[serde(default)]
    disk: Option<Disk>,
    /// Whether there is a backup every night; `None` if nobody knows.
    #[serde(default)]
    on: Option<bool>,
    /// When the next one begins.
    #[serde(default)]
    next: Option<u64>,
    /// When the one began that is not finished.
    #[serde(default)]
    unfinished: u64,
    /// How many directories look like a backup and are none.
    #[serde(default)]
    unreadable: u64,
    /// The newest backups; `None` from an older tool.
    #[serde(default)]
    backups: Option<Vec<Made>>,
    /// How many there are beside these.
    #[serde(default)]
    older: u64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
struct Disk {
    total: u64,
    free: u64,
}

/// One backup.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
struct Made {
    made: u64,
    proven: u64,
    live: bool,
    size: u64,
    datasets: Vec<String>,
    damaged: u64,
    damaged_before: u64,
}

/// The backups of one dataset.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
pub struct BackedUp {
    /// When the newest one was made that passed its drill.
    pub proven: u64,
}

impl BackupNote {
    /// Decodes a note. Fields that are not known are ignored, so that a newer tool may add some.
    ///
    /// # Errors
    ///
    /// A sentence without any text from the note: too long, not a note, of another version, or an age
    /// that nobody can mean.
    pub fn parse(bytes: &[u8]) -> Result<Self, &'static str> {
        if bytes.len() > MAX_NOTE_BYTES {
            return Err("the note about the backups is too long");
        }
        let note: Self = serde_json::from_slice(bytes)
            .map_err(|_| "the note about the backups cannot be understood")?;
        if note.version != 1 {
            return Err("the note about the backups has another version");
        }
        // Up to ten years.
        if note.max_age > 10 * 366 * 86_400 {
            return Err("the note about the backups allows any age");
        }
        Ok(note)
    }

    /// The backups as the console shows them; `None` from a tool that does not list them. `known` are the
    /// datasets of this server: other names stay out.
    #[must_use]
    pub fn listed(&self, known: &[&str]) -> Option<Backups> {
        let some = |t: u64| (t > 0).then_some(t);
        let mut made: Vec<_> = self.backups.as_ref()?.iter().collect();
        made.sort_by_key(|b| std::cmp::Reverse(b.made));
        let more = made.len().saturating_sub(MAX_BACKUPS);
        made.truncate(MAX_BACKUPS);
        Some(Backups {
            checked_at: self.checked,
            disk: self.disk.map(|d| Space {
                total_bytes: Bytes(u128::from(d.total)),
                available_bytes: Bytes(u128::from(d.free.min(d.total))),
            }),
            nightly: self.on,
            next_at: self.next.and_then(some),
            unfinished_since: some(self.unfinished),
            unreadable: self.unreadable,
            older: self
                .older
                .saturating_add(u64::try_from(more).unwrap_or(u64::MAX)),
            made: made
                .into_iter()
                .map(|b| BackupMade {
                    made_at: b.made,
                    proven_at: some(b.proven),
                    live: b.live,
                    size: Bytes(u128::from(b.size)),
                    datasets: known
                        .iter()
                        .filter(|name| b.datasets.iter().any(|d| d == *name))
                        .map(|name| (*name).to_owned())
                        .collect(),
                    damaged_files: b.damaged,
                    damaged_before: b.damaged_before,
                })
                .collect(),
        })
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, reason = "a failure is a failed test")]
mod tests {
    use super::*;

    #[test]
    fn the_console_gets_the_newest_backups_and_no_strange_names() {
        let one = |made: u64| {
            format!(
                r#"{{"made":{made},"proven":0,"live":true,"size":5,"datasets":["a","<b>"],"damaged":0,"damaged_before":1}}"#
            )
        };
        let list = (1..=70).map(one).collect::<Vec<_>>().join(",");
        let text = format!(
            r#"{{"version":1,"checked":50,"max_age":9,"left_out":[],"datasets":{{}},"disk":{{"total":9,"free":4}},
                "on":true,"next":99,"unfinished":0,"unreadable":2,"older":3,"backups":[{list}]}}"#
        );
        let note = BackupNote::parse(text.as_bytes()).unwrap();
        let shown = note.listed(&["a", "c"]).unwrap();
        assert_eq!((shown.made.len(), shown.older), (MAX_BACKUPS, 13));
        let newest = shown.made.first().unwrap();
        assert_eq!((newest.made_at, newest.proven_at), (70, None));
        assert_eq!(newest.datasets, ["a"]);
        assert_eq!((shown.nightly, shown.next_at), (Some(true), Some(99)));
        assert_eq!((shown.unfinished_since, shown.unreadable), (None, 2));
        // The disk was away: that is said, and is not "no backups".
        let away = text.replace(r#"{"total":9,"free":4}"#, "null");
        let away = BackupNote::parse(away.as_bytes()).unwrap();
        assert_eq!(away.listed(&[]).unwrap().disk, None);
        // An older tool.
        let old = r#"{"version":1,"checked":50,"max_age":9,"left_out":[],"datasets":{}}"#;
        let old = BackupNote::parse(old.as_bytes()).unwrap();
        assert_eq!(old.listed(&["a"]), None);
    }

    #[test]
    fn only_a_whole_note_is_taken() {
        let good = r#"{"version":1,"checked":50,"max_age":9,"left_out":["b"],"datasets":{"a":{"proven":7}},"new":[]}"#;
        let note = BackupNote::parse(good.as_bytes()).unwrap();
        assert_eq!((note.checked, note.max_age), (50, 9));
        assert_eq!(note.datasets.get("a"), Some(&BackedUp { proven: 7 }));
        assert!(note.left_out.unwrap().contains("b"));
        let unseen = BackupNote::parse(good.replace("[\"b\"]", "null").as_bytes());
        assert_eq!(unseen.unwrap().left_out, None);
        for (from, to) in [
            ("\"version\":1", "\"version\":2"),
            ("50", "-50"),
            ("50", "1e99"),
            ("50", "\"50\""),
            ("\"checked\":50,", ""),
            ("\"max_age\":9", "\"max_age\":999999999999"),
            ("[\"b\"]", "\"b\""),
            ("{\"proven\":7}", "7"),
            ("}}", "}"),
        ] {
            let bad = good.replace(from, to);
            assert_ne!(bad, good);
            assert!(BackupNote::parse(bad.as_bytes()).is_err(), "{bad}");
        }
        assert!(BackupNote::parse(b"").is_err());
        assert!(BackupNote::parse("[".repeat(100_000).as_bytes()).is_err());
        let long = good.to_owned() + &" ".repeat(MAX_NOTE_BYTES);
        assert!(BackupNote::parse(long.as_bytes()).is_err());
    }
}
