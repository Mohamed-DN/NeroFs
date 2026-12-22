// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Mohamed-DN and NeroFS contributors
// Additional permission under AGPL-3.0 section 7: NeroFS Plugin Exception 1.0 (LICENSE-EXCEPTION.md)

//! Journal tests (WP-1.2 acceptance criteria). They live inside the crate so they can use the
//! `sim` module without a self dev-dependency.

#![allow(
    clippy::disallowed_methods,
    clippy::disallowed_types,
    reason = "tests drive real OS files, env knobs, and wall-clock timeouts"
)]

mod basic;
mod crash;
#[cfg(target_os = "linux")]
mod error_writes;
mod failure;
#[cfg(unix)]
mod kill;
mod recovery;
mod rotate;
mod scrub;
mod tk1;

use nerofs_core::id::{DatasetId, Lsn};

use crate::journal::{Journal, JournalOptions};
use crate::sim::SimDir;

pub(crate) const DATASET: DatasetId = DatasetId::from_bytes([0x42; 16]);

/// Deterministic payload of a record: a function of its LSN only, so any copy can be checked.
pub(crate) fn payload(lsn: Lsn) -> Vec<u8> {
    let n = usize::try_from(lsn.get() % 300).unwrap_or(0);
    let seed = lsn.get().to_be_bytes();
    (0..n).map(|i| seed[i % 8] ^ (i as u8)).collect()
}

pub(crate) fn kind(lsn: Lsn) -> u16 {
    u16::try_from(lsn.get() % 7).unwrap_or(0) + 1
}

pub(crate) fn small() -> JournalOptions {
    JournalOptions {
        segment_bytes: 1024,
    }
}

pub(crate) fn open_sim(dir: &SimDir, known: Lsn) -> Journal<SimDir> {
    Journal::open(dir.clone(), DATASET, small(), known)
        .unwrap()
        .0
}
