// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Mohamed-DN and NeroFS contributors
// Additional permission under AGPL-3.0 section 7: NeroFS Plugin Exception 1.0 (LICENSE-EXCEPTION.md)

//! The note that `nerofs-disks --save` leaves for the server (`plan/phase-3/ALERTS.md`, section 4b).
//!
//! The tool runs as root and may ask the disks; the server may not. The note has numbers and the names of
//! datasets only.

use std::collections::BTreeMap;

use serde::Deserialize;

/// Largest note that is read. A dataset takes about 80 bytes.
pub const MAX_NOTE_BYTES: usize = 64 * 1024;

/// What the disks said at the last look.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
pub struct DiskNote {
    version: u32,
    /// When it was made, in seconds since 1970.
    pub checked: u64,
    /// The disks under each dataset.
    pub datasets: BTreeMap<String, DiskCount>,
}

/// How many disks of a dataset said what.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
pub struct DiskCount {
    /// Those that expect to fail, or count new errors.
    pub warns: u32,
    /// Those that say nothing bad. That is no promise.
    pub quiet: u32,
    /// Those that say nothing at all.
    pub unknown: u32,
}

impl DiskNote {
    /// Decodes a note. Fields that are not known are ignored, so that a newer tool may add some.
    ///
    /// # Errors
    ///
    /// A sentence without any text from the note: too long, not a note, or of another version.
    pub fn parse(bytes: &[u8]) -> Result<Self, &'static str> {
        if bytes.len() > MAX_NOTE_BYTES {
            return Err("the note about the disks is too long");
        }
        let note: Self = serde_json::from_slice(bytes)
            .map_err(|_| "the note about the disks cannot be understood")?;
        if note.version != 1 {
            return Err("the note about the disks has another version");
        }
        Ok(note)
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, reason = "a failure is a failed test")]
mod tests {
    use super::*;

    #[test]
    fn only_a_whole_note_of_this_version_is_taken() {
        let good = r#"{"version":1,"checked":5,"more":1,"datasets":{"a":{"warns":1,"quiet":2,"unknown":3}}}"#;
        let note = DiskNote::parse(good.as_bytes()).unwrap();
        let count = note.datasets["a"];
        assert_eq!(
            (note.checked, count.warns, count.quiet, count.unknown),
            (5, 1, 2, 3)
        );
        for (from, to) in [
            ("\"version\":1", "\"version\":2"),
            ("\"checked\":5", "\"checked\":-5"),
            ("\"warns\":1,", ""),
            ("\"warns\":1", "\"warns\":true"),
            ("}}}", "}}"),
        ] {
            assert!(
                DiskNote::parse(good.replace(from, to).as_bytes()).is_err(),
                "{to}"
            );
        }
        assert!(DiskNote::parse(b"").is_err());
        assert!(DiskNote::parse("[".repeat(60_000).as_bytes()).is_err());
        let long = format!("{good}{}", " ".repeat(MAX_NOTE_BYTES));
        assert!(DiskNote::parse(long.as_bytes()).is_err());
    }
}
