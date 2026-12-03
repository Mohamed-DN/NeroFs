// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Mohamed-DN and NeroFS contributors
// Additional permission under AGPL-3.0 section 7: NeroFS Plugin Exception 1.0 (LICENSE-EXCEPTION.md)

//! Shared test helpers: fixture trees copied into a temporary directory.

#![allow(
    dead_code,
    missing_docs,
    unreachable_pub,
    clippy::expect_used,
    clippy::unwrap_used,
    clippy::panic
)]

use std::path::{Path, PathBuf};

use nerofs_advisor::probe::sample::{SampleSeries, Snapshot};
use nerofs_advisor::roots::Roots;

/// The committed fixtures directory.
pub fn fixtures() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures")
}

fn copy_tree(src: &Path, dst: &Path) {
    std::fs::create_dir_all(dst).expect("create dir");
    for entry in std::fs::read_dir(src).expect("read fixture dir") {
        let entry = entry.expect("entry");
        let name = entry.file_name().to_string_lossy().replace("%3A", ":");
        let target = dst.join(name);
        if entry.file_type().expect("type").is_dir() {
            copy_tree(&entry.path(), &target);
        } else {
            std::fs::copy(entry.path(), &target).expect("copy fixture file");
        }
    }
}

/// A fixture tree copied to a temporary directory (so `%3A` becomes `:`), with its roots.
pub struct Tree {
    pub dir: tempfile::TempDir,
    pub roots: Roots,
}

/// Copies `tests/fixtures/<name>` (for example `lab` or `synthetic/nic`).
pub fn tree(name: &str) -> Tree {
    let dir = tempfile::tempdir().expect("tempdir");
    copy_tree(&fixtures().join(name), dir.path());
    let roots = Roots::under(dir.path());
    Tree { dir, roots }
}

/// The three counter snapshots of the lab capture, as a series (time from the `t_secs` files).
pub fn lab_series() -> SampleSeries {
    let mut snapshots = Vec::new();
    let base = tempfile::tempdir().expect("tempdir");
    copy_tree(&fixtures().join("lab/samples"), base.path());
    let mut t0 = None;
    for i in 0..3 {
        let dir = base.path().join(i.to_string());
        let secs: f64 = std::fs::read_to_string(dir.join("t_secs"))
            .expect("t_secs")
            .trim()
            .parse()
            .expect("number");
        let t0 = *t0.get_or_insert(secs);
        snapshots.push(Snapshot::read(&Roots::under(&dir), secs - t0));
    }
    SampleSeries { snapshots }
}
