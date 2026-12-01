// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Mohamed-DN and NeroFS contributors
// Additional permission under AGPL-3.0 section 7: NeroFS Plugin Exception 1.0 (LICENSE-EXCEPTION.md)

//! Tests of the VFS core (`WP-1.5.md` §8): shared harness.
//!
//! The harness runs the production VFS over the three crash simulators (`MemEngine`, `SimDir`,
//! `SimData`) behind thin wrappers that share one I/O countdown (`crash` module), converts its
//! results into the reference model's vocabulary and reads back the whole visible state.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    reason = "test harness: a failure must abort the test"
)]

mod crash;
mod prop;
#[cfg(target_os = "linux")]
mod real;
mod unit;

use std::collections::BTreeMap;
use std::sync::Arc;
use std::time::Duration;

use nerofs_core::id::{DatasetId, InodeId};
use nerofs_core::time::{Clock, ManualClock};
use nerofs_core::{ErrorKind, Result};
use nerofs_journal::JournalOptions;
use nerofs_journal::dir::JournalDir;
use nerofs_metadata::engine::MetadataEngine;

use super::{ApplierMode, Attr, DirPage, SetAttr, Vfs, VfsOptions};
use crate::data::DataStore;
use crate::model::{self, Model, Op, Outcome};
use crate::vfs::FileType;

pub(super) const DATASET: DatasetId = DatasetId::from_bytes([0x5a; 16]);
/// Wall time of every harness clock at start.
pub(super) const START_NANOS: i64 = 1_700_000_000_000_000_000;

/// Options for deterministic tests: manual applier, small segments, no automatic checkpoint.
pub(super) fn manual_options() -> VfsOptions {
    VfsOptions {
        journal: JournalOptions {
            segment_bytes: 16 * 1024,
        },
        checkpoint_bytes: u64::MAX,
        checkpoint_interval: Duration::from_secs(1_000_000),
        batch_records: 7,
        recovery_commit_records: 5,
        applier: ApplierMode::Manual,
        ..VfsOptions::default()
    }
}

pub(super) fn clock() -> Arc<ManualClock> {
    Arc::new(ManualClock::new(START_NANOS))
}

pub(super) fn dyn_clock(c: &Arc<ManualClock>) -> Arc<dyn Clock> {
    Arc::clone(c) as Arc<dyn Clock>
}

pub(super) fn id(n: u64) -> InodeId {
    InodeId::new(n).unwrap()
}

pub(super) fn kind<T: std::fmt::Debug>(r: Result<T>) -> ErrorKind {
    r.unwrap_err().kind()
}

fn file_type(t: FileType) -> model::FileType {
    match t {
        FileType::Regular => model::FileType::Regular,
        FileType::Directory => model::FileType::Directory,
    }
}

/// A production `Attr` in the model's vocabulary.
pub(super) fn to_model_attr(a: &Attr) -> model::Attr {
    model::Attr {
        ino: a.ino,
        file_type: file_type(a.file_type),
        mode: a.mode,
        uid: a.uid,
        gid: a.gid,
        size: a.size,
        nlink: a.nlink,
        generation: a.generation,
        change: a.change,
        parent: a.parent,
        atime: a.atime,
        mtime: a.mtime,
        ctime: a.ctime,
        btime: a.btime,
    }
}

fn to_model_page(p: DirPage) -> model::DirPage {
    model::DirPage {
        entries: p
            .entries
            .into_iter()
            .map(|e| model::DirEntry {
                name: e.name,
                ino: e.ino,
                file_type: file_type(e.file_type),
            })
            .collect(),
        next: p.next,
    }
}

fn fold<T>(r: Result<T>, ok: impl FnOnce(T) -> Outcome) -> Outcome {
    match r {
        Ok(v) => ok(v),
        Err(e) => Outcome::Err(e.kind()),
    }
}

/// Runs `op` on the production VFS and folds the result like `model::apply` does.
pub(super) fn run_vfs<E, D, S>(v: &Vfs<E, D, S>, op: &Op) -> Outcome
where
    E: MetadataEngine + 'static,
    D: JournalDir + 'static,
    S: DataStore + 'static,
{
    let attr = |a: Attr| Outcome::Attr(to_model_attr(&a));
    match op {
        Op::Lookup { dir, name } => fold(v.lookup(*dir, name), attr),
        Op::Getattr { ino } => fold(v.getattr(*ino), attr),
        Op::Create {
            dir,
            name,
            mode,
            uid,
            gid,
        } => fold(v.create(*dir, name, *mode, *uid, *gid), attr),
        Op::Mkdir {
            dir,
            name,
            mode,
            uid,
            gid,
        } => fold(v.mkdir(*dir, name, *mode, *uid, *gid), attr),
        Op::Read { ino, offset, len } => fold(v.read(*ino, *offset, *len), Outcome::Data),
        Op::Write {
            ino,
            offset,
            data,
            class,
        } => fold(v.write(*ino, *offset, data, *class), |w| {
            Outcome::Written(w.written)
        }),
        Op::Setattr { ino, set } => fold(
            v.setattr(
                *ino,
                SetAttr {
                    size: set.size,
                    mode: set.mode,
                    atime: set.atime,
                    mtime: set.mtime,
                },
            ),
            attr,
        ),
        Op::Unlink { dir, name } => fold(v.unlink(*dir, name), |()| Outcome::Done),
        Op::Rmdir { dir, name } => fold(v.rmdir(*dir, name), |()| Outcome::Done),
        Op::Rename {
            sdir,
            sname,
            ddir,
            dname,
        } => fold(v.rename(*sdir, sname, *ddir, dname), |()| Outcome::Done),
        Op::Readdir { dir, after, limit } => fold(v.readdir(*dir, after.as_deref(), *limit), |p| {
            Outcome::Page(to_model_page(p))
        }),
        Op::Sync => fold(v.sync(), |_| Outcome::Done),
    }
}

/// Whether a successful `op` was acknowledged `local-durable` (it synced every earlier record).
pub(super) fn acks_durably(op: &Op, outcome: &Outcome) -> bool {
    if matches!(outcome, Outcome::Err(_) | Outcome::ModelLimit) {
        return false;
    }
    match op {
        Op::Create { .. }
        | Op::Mkdir { .. }
        | Op::Setattr { .. }
        | Op::Unlink { .. }
        | Op::Rmdir { .. }
        | Op::Rename { .. }
        | Op::Sync => true,
        Op::Write { class, .. } => *class == nerofs_core::durability::Durability::LocalDurable,
        Op::Lookup { .. } | Op::Getattr { .. } | Op::Read { .. } | Op::Readdir { .. } => false,
    }
}

/// The whole visible state of a dataset, in the model's vocabulary.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct State {
    pub(super) attrs: Vec<model::Attr>,
    pub(super) files: BTreeMap<InodeId, Vec<u8>>,
    pub(super) dirs: BTreeMap<InodeId, Vec<(Vec<u8>, InodeId)>>,
}

pub(super) fn model_state(m: &Model) -> State {
    let attrs = m.all_attrs();
    let mut files = BTreeMap::new();
    let mut dirs = BTreeMap::new();
    for a in &attrs {
        if let Some(b) = m.file_bytes(a.ino) {
            files.insert(a.ino, b.to_vec());
        }
        if let Some(d) = m.dir_entries(a.ino) {
            dirs.insert(a.ino, d);
        }
    }
    State { attrs, files, dirs }
}

/// Reads the whole state through the public API: every inode reachable from the root.
pub(super) fn vfs_state<E, D, S>(v: &Vfs<E, D, S>) -> Result<State>
where
    E: MetadataEngine + 'static,
    D: JournalDir + 'static,
    S: DataStore + 'static,
{
    let mut attrs = BTreeMap::new();
    let mut files = BTreeMap::new();
    let mut dirs = BTreeMap::new();
    let mut stack = vec![InodeId::ROOT];
    while let Some(ino) = stack.pop() {
        let a = v.getattr(ino)?;
        match a.file_type {
            FileType::Directory => {
                let mut entries = Vec::new();
                let mut after: Option<Vec<u8>> = None;
                loop {
                    let page = v.readdir(ino, after.as_deref(), super::MAX_READDIR)?;
                    for e in &page.entries {
                        entries.push((e.name.clone(), e.ino));
                        stack.push(e.ino);
                    }
                    match page.next {
                        Some(n) => after = Some(n),
                        None => break,
                    }
                }
                dirs.insert(ino, entries);
            }
            FileType::Regular => {
                let mut bytes = Vec::new();
                let max = u32::try_from(crate::data::MAX_IO).unwrap();
                loop {
                    let chunk = v.read(ino, bytes.len() as u64, max)?;
                    if chunk.is_empty() {
                        break;
                    }
                    bytes.extend_from_slice(&chunk);
                }
                files.insert(ino, bytes);
            }
        }
        attrs.insert(ino, to_model_attr(&a));
    }
    Ok(State {
        attrs: attrs.into_values().collect(),
        files,
        dirs,
    })
}

/// Number of `I` and `D` keys in an engine (for orphan checks).
pub(super) fn engine_counts<E: MetadataEngine>(e: &E) -> (usize, usize) {
    use nerofs_metadata::engine::ReadTxn;
    use std::ops::Bound;
    let r = e.read().unwrap();
    let all = r
        .range(Bound::Unbounded, Bound::Unbounded, usize::MAX)
        .unwrap();
    let inodes = all.iter().filter(|(k, _)| k.first() == Some(&b'I')).count();
    let dirents = all.iter().filter(|(k, _)| k.first() == Some(&b'D')).count();
    (inodes, dirents)
}

/// Reads an environment variable as a count, with a default.
pub(super) fn env_count(name: &str, default: u64) -> u64 {
    std::env::var(name)
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(default)
}

#[test]
fn max_io_has_one_value_everywhere() {
    // The model keeps its own constant for independence (R-1.5-13); it must agree.
    assert_eq!(crate::data::MAX_IO, crate::record::MAX_IO);
    assert_eq!(model::MAX_IO as usize, crate::record::MAX_IO);
    assert_eq!(model::MAX_READDIR, super::MAX_READDIR);
    assert_eq!(model::MAX_PARENT_STEPS, super::MAX_PARENT_STEPS);
    assert_eq!(model::MAX_FILE_SIZE, crate::record::MAX_FILE_SIZE);
}
