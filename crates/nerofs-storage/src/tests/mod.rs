// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Mohamed-DN and NeroFS contributors
// Additional permission under AGPL-3.0 section 7: NeroFS Plugin Exception 1.0 (LICENSE-EXCEPTION.md)

//! Tests for WP-1.4: backend and pool, fsync-error propagation (INV-2), plane operations,
//! confinement (ROADMAP A9, TM-PT-07) with real hostile trees, races, and the differential
//! property between the two resolvers.
//!
//! Every confinement test builds a sandbox with `root/` (the plane) and `outside/` (secret files
//! the plane must never reach) and checks after the test that nothing outside `root/` changed.

#![cfg(target_os = "linux")]
#![allow(
    clippy::disallowed_methods,
    reason = "tests build and inspect host trees directly, outside the plane"
)]

mod confinement;
mod fsync;
mod hardening;
mod ops;
mod pool;
mod props;
mod race;
#[cfg(feature = "io-uring")]
mod uring;

use std::collections::BTreeMap;
use std::ffi::OsString;
use std::fmt::Debug;
use std::fs;
use std::os::fd::AsRawFd;
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::{MetadataExt, PermissionsExt, symlink};
use std::path::{Path, PathBuf};
use std::sync::Arc;

use nerofs_core::id::DatasetId;
use nerofs_core::{ErrorKind, Result};

use crate::{
    BlockingPool, BlockingPoolConfig, IoBackend, IoClass, IoContext, NativePlane, RelPath,
    ResolvePolicy,
};

/// Both resolvers; every plane test runs under each.
pub(crate) const POLICIES: [ResolvePolicy; 2] =
    [ResolvePolicy::Openat2Only, ResolvePolicy::WalkOnly];

/// Hostile symlinks placed in every sandbox root; a path through any of them must be refused.
pub(crate) const ESCAPES: [&str; 11] = [
    "up",
    "abs",
    "abs_secret",
    "root_link",
    "loop",
    "loop_a",
    "magic_fd",
    "magic_root",
    "magic_cwd",
    "inside_link",
    "sub/deep_up",
];

pub(crate) fn ctx() -> IoContext {
    IoContext::new(DatasetId::from_bytes([7; 16]), IoClass::Foreground)
}

pub(crate) fn p(s: &str) -> RelPath {
    RelPath::try_from(s).unwrap()
}

pub(crate) fn kind<T: Debug>(r: Result<T>) -> ErrorKind {
    r.unwrap_err().kind()
}

/// The backend under test: the blocking pool, or with `NEROFS_TEST_BACKEND=uring` (feature
/// `io-uring`) the io_uring backend, so the whole suite runs against both (R-1.7b-8). A requested
/// io_uring backend that the kernel refuses fails the test instead of skipping it.
pub(crate) fn pool() -> Arc<dyn IoBackend> {
    #[cfg(feature = "io-uring")]
    if std::env::var("NEROFS_TEST_BACKEND").as_deref() == Ok("uring") {
        return Arc::new(crate::UringBackend::new(crate::UringConfig::default()).unwrap());
    }
    Arc::new(BlockingPool::new(BlockingPoolConfig::default()).unwrap())
}

/// Mode, length, mtime, ctime and content (file bytes or link target) of one outside object.
type Entry = (u32, u64, i64, i64, i64, i64, Vec<u8>);

#[derive(Debug, PartialEq, Eq)]
struct Snapshot {
    base_names: Vec<OsString>,
    outside: BTreeMap<PathBuf, Entry>,
}

/// A temporary `root/` for the plane next to an `outside/` tree that must never change.
pub(crate) struct Sandbox {
    _tmp: tempfile::TempDir,
    pub(crate) base: PathBuf,
    pub(crate) root: PathBuf,
    pub(crate) outside: PathBuf,
    /// Held open so `/proc/self/fd/N` is a magic link to `outside/`.
    outside_dir: fs::File,
    snapshot: Snapshot,
}

impl Sandbox {
    pub(crate) fn new() -> Self {
        let tmp = tempfile::tempdir().unwrap();
        let base = tmp.path().to_path_buf();
        let root = base.join("root");
        let outside = base.join("outside");
        fs::create_dir(&outside).unwrap();
        fs::write(outside.join("secret"), b"top secret").unwrap();
        fs::create_dir(outside.join("dir")).unwrap();
        fs::write(outside.join("dir/inner"), b"inner").unwrap();
        let outside_dir = fs::File::open(&outside).unwrap();
        let mut sb = Self {
            _tmp: tmp,
            base,
            root,
            outside,
            outside_dir,
            snapshot: Snapshot {
                base_names: Vec::new(),
                outside: BTreeMap::new(),
            },
        };
        sb.make_root();
        sb.snapshot = sb.take_snapshot();
        sb
    }

    /// Recreates `root/` with its benign and hostile entries.
    pub(crate) fn reset(&self) {
        fs::remove_dir_all(&self.root).unwrap();
        self.make_root();
    }

    fn make_root(&self) {
        let r = &self.root;
        fs::create_dir(r).unwrap();
        fs::set_permissions(r, fs::Permissions::from_mode(0o700)).unwrap();
        fs::create_dir(r.join("sub")).unwrap();
        fs::write(r.join("sub/file"), b"inside").unwrap();
        fs::write(r.join("file"), b"root file").unwrap();
        symlink("../outside", r.join("up")).unwrap();
        symlink(&self.outside, r.join("abs")).unwrap();
        symlink(self.outside.join("secret"), r.join("abs_secret")).unwrap();
        symlink("/", r.join("root_link")).unwrap();
        symlink("loop", r.join("loop")).unwrap();
        symlink("loop_b", r.join("loop_a")).unwrap();
        symlink("loop_a", r.join("loop_b")).unwrap();
        let fd = self.outside_dir.as_raw_fd();
        symlink(format!("/proc/self/fd/{fd}"), r.join("magic_fd")).unwrap();
        symlink("/proc/self/root", r.join("magic_root")).unwrap();
        symlink("/proc/self/cwd", r.join("magic_cwd")).unwrap();
        symlink("sub", r.join("inside_link")).unwrap();
        symlink(self.outside.join("new_file"), r.join("dangling_out")).unwrap();
        symlink("../../outside", r.join("sub/deep_up")).unwrap();
    }

    pub(crate) fn plane(&self, policy: ResolvePolicy, backend: Arc<dyn IoBackend>) -> NativePlane {
        NativePlane::open(&self.root, policy, backend).unwrap()
    }

    fn take_snapshot(&self) -> Snapshot {
        let mut base_names: Vec<OsString> = fs::read_dir(&self.base)
            .unwrap()
            .map(|e| e.unwrap().file_name())
            .collect();
        base_names.sort();
        let mut outside = BTreeMap::new();
        walk(&self.outside, &mut outside);
        Snapshot {
            base_names,
            outside,
        }
    }

    /// Nothing outside `root/` changed: the `outside/` tree byte for byte (content, mode, size,
    /// mtime, ctime) and no new entry next to `root/`.
    pub(crate) fn assert_outside_unchanged(&self) {
        assert_eq!(
            self.take_snapshot(),
            self.snapshot,
            "something outside the plane root changed"
        );
    }

    /// As [`Self::assert_outside_unchanged`], for tests that rearrange the base directory.
    pub(crate) fn assert_outside_tree_unchanged(&self) {
        assert_eq!(
            self.take_snapshot().outside,
            self.snapshot.outside,
            "the outside tree changed"
        );
    }
}

fn walk(dir: &Path, out: &mut BTreeMap<PathBuf, Entry>) {
    for entry in fs::read_dir(dir).unwrap() {
        let path = entry.unwrap().path();
        let m = fs::symlink_metadata(&path).unwrap();
        let content = if m.file_type().is_symlink() {
            fs::read_link(&path)
                .unwrap()
                .as_os_str()
                .as_bytes()
                .to_vec()
        } else if m.is_file() {
            fs::read(&path).unwrap()
        } else {
            Vec::new()
        };
        out.insert(
            path.clone(),
            (
                m.mode(),
                m.len(),
                m.mtime(),
                m.mtime_nsec(),
                m.ctime(),
                m.ctime_nsec(),
                content,
            ),
        );
        if m.is_dir() {
            walk(&path, out);
        }
    }
}
