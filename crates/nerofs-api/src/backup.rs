// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Mohamed-DN and NeroFS contributors
// Additional permission under AGPL-3.0 section 7: NeroFS Plugin Exception 1.0 (LICENSE-EXCEPTION.md)

//! The note that `nerofs-backup status --note` leaves for the server (`plan/phase-3/ALERTS.md`, section 4).
//!
//! The tool runs as root and sees the backup disk; the server does not. The note has times and names of
//! datasets only, and the server never shows a text from it.

use std::collections::{BTreeMap, BTreeSet};

use serde::Deserialize;

/// Largest note that is read. A dataset takes about 150 bytes.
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
}

#[cfg(test)]
#[allow(clippy::unwrap_used, reason = "a failure is a failed test")]
mod tests {
    use super::*;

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
