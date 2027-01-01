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
    clippy::disallowed_methods,
    clippy::disallowed_types,
    reason = "test harness drives real OS files, env knobs, child processes, and wall-clock polling"
)]

mod beside_checkpoint;
mod binding;
mod crash;
mod damage;
mod extended_model;
mod file_ops;
mod find;
mod gc;
#[cfg(unix)]
mod image;
mod large_manifests;
mod mb3;
mod metadata_damage;
mod my_versions;
mod new_blocks;
mod object;
mod object_crash;
mod prop;
mod reads;
#[cfg(target_os = "linux")]
mod real;
mod recover;
mod remote;
mod schedule;
mod scrub;
mod sim_keys;
mod small_writes;
mod story;
mod story_model;
mod tiers;
mod unit;
mod v2;
mod wp24a;
mod wp24b;
mod wp24c;
mod wp25a;
mod wp25a_limits;
mod wp25c;
mod wp25c_space;
mod wp25d;
mod wp25d_binding;
mod wp25d_crash;
mod wp25d_domains;
mod wp25d_erase;
mod wp25d_purge;
mod wp25d_residuals;
mod wp25d_roll;

use std::collections::BTreeMap;
use std::sync::Arc;
use std::time::Duration;

use nerofs_core::id::{DatasetId, InodeId};
use nerofs_core::principal::Principal;
use nerofs_core::time::{Clock, ManualClock};
use nerofs_core::{ErrorKind, Result};
use nerofs_journal::JournalOptions;
use nerofs_journal::dir::JournalDir;
use nerofs_journal::journal::SEGMENT_SUFFIX;
use nerofs_journal::sim::SimDir;
use nerofs_metadata::engine::MetadataEngine;

use super::{ApplierMode, Attr, DirPage, SetAttr, SetTime, Vfs, VfsOptions};
use crate::data::DataStore;
use crate::model::{self, Call, Model, Op, Outcome};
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

/// The journal segments in `dir`, in LSN order; the directory also holds the durable mark.
pub(super) fn segment_files(dir: &SimDir) -> Vec<String> {
    let mut names = dir.list().unwrap();
    names.retain(|n| n.ends_with(SEGMENT_SUFFIX));
    names.sort();
    names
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
        FileType::Symlink => model::FileType::Symlink,
        FileType::Fifo | FileType::Socket | FileType::CharDevice | FileType::BlockDevice => {
            unreachable!("special files not in phase-1 model")
        }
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
                cookie: e.cookie,
            })
            .collect(),
        eof: p.eof,
        verifier: p.verifier,
    }
}

fn fold<T>(r: Result<T>, ok: impl FnOnce(T) -> Outcome) -> Outcome {
    match r {
        Ok(v) => ok(v),
        Err(e) => Outcome::Err(e.kind()),
    }
}

fn to_set_time(t: model::SetTime) -> SetTime {
    match t {
        model::SetTime::Now => SetTime::Now,
        model::SetTime::At(t) => SetTime::At(t),
    }
}

/// Runs `call` on the production VFS and folds the result like `model::apply` does.
pub(super) fn run_vfs<E, D, S>(v: &Vfs<E, D, S>, call: &Call) -> Outcome
where
    E: MetadataEngine + 'static,
    D: JournalDir + 'static,
    S: DataStore + 'static,
{
    let p = &call.who;
    let attr = |a: Attr| Outcome::Attr(to_model_attr(&a));
    match &call.op {
        Op::Lookup { dir, name } => fold(v.lookup(p, *dir, name), attr),
        Op::Getattr { ino } => fold(v.getattr(*ino), attr),
        Op::Access { ino, mask } => fold(v.access(p, *ino, *mask), Outcome::Granted),
        Op::Create { dir, name, mode } => fold(v.create(p, *dir, name, *mode), attr),
        Op::Mkdir { dir, name, mode } => fold(v.mkdir(p, *dir, name, *mode), attr),
        Op::CreateExcl {
            dir,
            name,
            mode,
            verifier,
        } => fold(
            v.create_exclusive(p, *dir, name, *mode, *verifier),
            |(a, c)| Outcome::Created(to_model_attr(&a), c),
        ),
        Op::Symlink { dir, name, target } => fold(v.symlink(p, *dir, name, target), attr),
        Op::Readlink { ino } => fold(v.readlink(*ino), Outcome::Target),
        Op::Link { ino, dir, name } => fold(v.link(p, *ino, *dir, name), attr),
        Op::Read { ino, offset, len } => fold(v.read(p, *ino, *offset, *len), Outcome::Data),
        Op::Write {
            ino,
            offset,
            data,
            class,
        } => fold(v.write(p, *ino, *offset, data, *class), |w| {
            Outcome::Written(w.written)
        }),
        Op::Setattr { ino, set } => fold(
            v.setattr(
                p,
                *ino,
                SetAttr {
                    size: set.size,
                    mode: set.mode,
                    uid: set.uid,
                    gid: set.gid,
                    atime: set.atime.map(to_set_time),
                    mtime: set.mtime.map(to_set_time),
                },
            ),
            attr,
        ),
        Op::Unlink { dir, name } => fold(v.unlink(p, *dir, name), |_| Outcome::Done),
        Op::Rmdir { dir, name } => fold(v.rmdir(p, *dir, name), |_| Outcome::Done),
        Op::Rename {
            sdir,
            sname,
            ddir,
            dname,
        } => fold(v.rename(p, *sdir, sname, *ddir, dname), |_| Outcome::Done),
        Op::Readdir {
            dir,
            cookie,
            verifier,
            limit,
        } => fold(v.readdir(p, *dir, *cookie, *verifier, *limit), |pg| {
            Outcome::Page(to_model_page(pg))
        }),
        Op::Sync => fold(v.sync(), |_| Outcome::Done),
    }
}

/// Whether a successful call was acknowledged `local-durable` (it synced every earlier record).
pub(super) fn acks_durably(call: &Call, outcome: &Outcome) -> bool {
    if matches!(outcome, Outcome::Err(_) | Outcome::ModelLimit) {
        return false;
    }
    match &call.op {
        Op::Create { .. }
        | Op::Mkdir { .. }
        | Op::CreateExcl { .. }
        | Op::Symlink { .. }
        | Op::Link { .. }
        | Op::Unlink { .. }
        | Op::Rmdir { .. }
        | Op::Rename { .. }
        | Op::Sync => true,
        // Setting nothing changes nothing, so it syncs nothing.
        Op::Setattr { set, .. } => *set != crate::model::SetAttr::default(),
        Op::Write { class, .. } => *class == nerofs_core::durability::Durability::LocalDurable,
        Op::Lookup { .. }
        | Op::Getattr { .. }
        | Op::Access { .. }
        | Op::Readlink { .. }
        | Op::Read { .. }
        | Op::Readdir { .. } => false,
    }
}

/// The whole visible state of a dataset, in the model's vocabulary.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct State {
    pub(super) attrs: Vec<model::Attr>,
    pub(super) files: BTreeMap<InodeId, Vec<u8>>,
    pub(super) dirs: BTreeMap<InodeId, Vec<(Vec<u8>, InodeId)>>,
    /// Cookie of every entry, by directory, in name order.
    pub(super) cookies: BTreeMap<InodeId, Vec<(Vec<u8>, u64)>>,
    /// Symlink targets.
    pub(super) links: BTreeMap<InodeId, Vec<u8>>,
}

pub(super) fn model_state(m: &Model) -> State {
    let attrs = m.all_attrs();
    let mut files = BTreeMap::new();
    let mut dirs = BTreeMap::new();
    let mut cookies = BTreeMap::new();
    let mut links = BTreeMap::new();
    for a in &attrs {
        if let Some(b) = m.file_bytes(a.ino) {
            files.insert(a.ino, b.to_vec());
        }
        if let Some(d) = m.dir_entries(a.ino) {
            dirs.insert(a.ino, d);
        }
        if let Some(c) = m.dir_cookies(a.ino) {
            cookies.insert(a.ino, c);
        }
        if let Some(t) = m.link_target(a.ino) {
            links.insert(a.ino, t.to_vec());
        }
    }
    State {
        attrs,
        files,
        dirs,
        cookies,
        links,
    }
}

/// The read calls that a dataset and a view of one of its snapshots have in common, as root.
pub(super) trait Shown {
    fn attr(&self, ino: InodeId) -> Result<Attr>;
    fn page(&self, dir: InodeId, cookie: u64, verifier: u64) -> Result<DirPage>;
    fn bytes(&self, ino: InodeId, offset: u64, len: u32) -> Result<Vec<u8>>;
    fn target(&self, ino: InodeId) -> Result<Vec<u8>>;
}

macro_rules! shown {
    ($t:ty) => {
        impl<E, D, S> Shown for $t
        where
            E: MetadataEngine + 'static,
            D: JournalDir + 'static,
            S: DataStore + 'static,
        {
            fn attr(&self, ino: InodeId) -> Result<Attr> {
                self.getattr(ino)
            }
            fn page(&self, dir: InodeId, cookie: u64, verifier: u64) -> Result<DirPage> {
                self.readdir(&root(), dir, cookie, verifier, super::MAX_READDIR)
            }
            fn bytes(&self, ino: InodeId, offset: u64, len: u32) -> Result<Vec<u8>> {
                self.read(&root(), ino, offset, len)
            }
            fn target(&self, ino: InodeId) -> Result<Vec<u8>> {
                self.readlink(ino)
            }
        }
    };
}
shown!(Vfs<E, D, S>);
shown!(super::SnapshotView<'_, E, D, S>);

/// Reads the whole state through the public API: every inode reachable from the root. Hard links
/// make an inode reachable by several names; it is read once.
pub(super) fn vfs_state(v: &impl Shown) -> Result<State> {
    let mut attrs = BTreeMap::new();
    let mut files = BTreeMap::new();
    let mut dirs = BTreeMap::new();
    let mut cookies = BTreeMap::new();
    let mut links = BTreeMap::new();
    let mut stack = vec![InodeId::ROOT];
    while let Some(ino) = stack.pop() {
        if attrs.contains_key(&ino) {
            continue;
        }
        let a = v.attr(ino)?;
        match a.file_type {
            FileType::Directory => {
                let mut entries = Vec::new();
                let mut cks = Vec::new();
                let mut cookie = 0u64;
                let mut verifier = 0u64;
                loop {
                    let page = v.page(ino, cookie, verifier)?;
                    verifier = page.verifier;
                    for e in &page.entries {
                        assert!(e.cookie > cookie, "cookies must increase");
                        cookie = e.cookie;
                        entries.push((e.name.clone(), e.ino));
                        cks.push((e.name.clone(), e.cookie));
                        stack.push(e.ino);
                    }
                    if page.eof {
                        break;
                    }
                }
                entries.sort();
                cks.sort();
                dirs.insert(ino, entries);
                cookies.insert(ino, cks);
            }
            FileType::Regular => {
                let mut bytes = Vec::new();
                let max = u32::try_from(crate::data::MAX_IO).unwrap();
                loop {
                    let chunk = v.bytes(ino, bytes.len() as u64, max)?;
                    if chunk.is_empty() {
                        break;
                    }
                    bytes.extend_from_slice(&chunk);
                }
                files.insert(ino, bytes);
            }
            FileType::Symlink => {
                links.insert(ino, v.target(ino)?);
            }
            FileType::Fifo | FileType::Socket | FileType::CharDevice | FileType::BlockDevice => {
                unreachable!("special files not in phase-1 model")
            }
        }
        attrs.insert(ino, to_model_attr(&a));
    }
    Ok(State {
        attrs: attrs.into_values().collect(),
        files,
        dirs,
        cookies,
        links,
    })
}

/// Number of `I`, `D` and `R` keys in an engine (for orphan and cookie-index checks).
pub(super) fn engine_counts<E: MetadataEngine>(e: &E) -> (usize, usize, usize) {
    use nerofs_metadata::engine::ReadTxn;
    use std::ops::Bound;
    let r = e.read().unwrap();
    let all = r
        .range(Bound::Unbounded, Bound::Unbounded, usize::MAX)
        .unwrap();
    let inodes = all.iter().filter(|(k, _)| k.first() == Some(&b'I')).count();
    let dirents = all.iter().filter(|(k, _)| k.first() == Some(&b'D')).count();
    let cookies = all.iter().filter(|(k, _)| k.first() == Some(&b'R')).count();
    (inodes, dirents, cookies)
}

/// Reads an environment variable as a count, with a default. A value that is not a number panics:
/// a long run must not shrink to the default without a word.
pub(super) fn env_count(name: &str, default: u64) -> u64 {
    std::env::var(name).map_or(default, |v| {
        v.parse()
            .unwrap_or_else(|e| panic!("{name}={v}: not a count: {e}"))
    })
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

/// Uid 0, gid 0.
pub(super) fn root() -> Principal {
    Principal::root()
}

/// A caller with no supplementary groups.
pub(super) fn who(uid: u32, gid: u32) -> Principal {
    Principal::new(uid, gid, &[]).unwrap()
}
/// Every journal record variant an operation can produce, as named by [`variant_of`]. `Init`
/// and `Alloc` are not here: no workload operation produces them at a chosen moment, and
/// `crash_during_init`, `crash_ids_never_reused` and the refill test cover every I/O call of
/// both.
pub(super) const VARIANTS: [&str; 15] = [
    "create",
    "create_excl",
    "mkdir",
    "symlink",
    "link",
    "unlink_last",
    "unlink_survivor",
    "rmdir",
    "rename_plain",
    "rename_over_file",
    "rename_over_link",
    "rename_over_dir",
    "chown",
    "setattr",
    "write",
];

/// The journal record variant that `call` appends if the model accepts it, judged on the model
/// before the call. A call that logs nothing (a retransmitted exclusive create, a rename onto
/// the same inode, an empty write or setattr) has none.
pub(super) fn variant_of(m: &Model, call: &Call) -> Option<&'static str> {
    let root = Principal::root();
    let entry = |dir: InodeId, name: &[u8]| m.lookup(&root, dir, name).ok();
    Some(match &call.op {
        Op::Create { .. } => "create",
        Op::CreateExcl { dir, name, .. } => {
            if entry(*dir, name).is_some() {
                return None;
            }
            "create_excl"
        }
        Op::Mkdir { .. } => "mkdir",
        Op::Symlink { .. } => "symlink",
        Op::Link { .. } => "link",
        Op::Unlink { dir, name } => match entry(*dir, name) {
            Some(a) if a.nlink > 1 => "unlink_survivor",
            Some(_) => "unlink_last",
            None => return None,
        },
        Op::Rmdir { .. } => "rmdir",
        Op::Rename {
            sdir,
            sname,
            ddir,
            dname,
        } => {
            let src = entry(*sdir, sname)?;
            match entry(*ddir, dname) {
                None => "rename_plain",
                Some(d) if d.ino == src.ino => return None,
                Some(d) if d.file_type == model::FileType::Directory => "rename_over_dir",
                Some(d) if d.nlink > 1 => "rename_over_link",
                Some(_) => "rename_over_file",
            }
        }
        Op::Setattr { set, .. } if set.uid.is_some() || set.gid.is_some() => "chown",
        Op::Setattr { set, .. } if *set != model::SetAttr::default() => "setattr",
        Op::Write { data, .. } if !data.is_empty() => "write",
        _ => return None,
    })
}
