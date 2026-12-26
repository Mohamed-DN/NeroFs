// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Mohamed-DN and NeroFS contributors
// Additional permission under AGPL-3.0 section 7: NeroFS Plugin Exception 1.0 (LICENSE-EXCEPTION.md)

//! Ordered per-dataset write-ahead journal: segments, checksummed records, group commit, sticky
//! fsync failure, crash recovery and checkpoint retirement (`docs/STORAGE_ENGINE_DESIGN.md` §3,
//! `plan/phase-1/WP-1.2.md`).
//!
//! Status: **Implemented** in WP-1.2. Record payloads are opaque here; the VFS (step 1.5) defines
//! record kinds.
//!
//! - [`chain`]: another log, whose parts carry the hash of what was before (WP-3-AUDIT).
//! - [`mod@format`]: on-disk segment and record format.
//! - [`dir`]: the file seam; [`dir::FsDir`] on POSIX, `sim::SimDir` for crash tests.
//! - [`journal`]: [`Journal`] (single owner).
//! - [`group`]: [`GroupCommit`] (shared, one fsync per batch).
//! - [`scrub`]: re-reads live segments and compares them with what was written (WP-2.5b).
//! - [`watermark`]: the durable mark, which tells a damaged last batch from a torn tail.

pub mod chain;
pub mod dir;
pub mod format;
pub mod group;
pub mod journal;
pub mod scrub;
#[cfg(any(test, feature = "test-util"))]
pub mod sim;
#[cfg(test)]
mod tests;
pub mod watermark;

pub use group::GroupCommit;
pub use journal::{Journal, JournalOptions, Record, RecoveryReport};
pub use scrub::{JournalScrub, ScrubOutcome, ScrubProgress, ScrubReport};
pub use watermark::MarkState;
