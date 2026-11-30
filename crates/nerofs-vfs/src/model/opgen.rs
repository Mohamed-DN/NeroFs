// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Mohamed-DN and NeroFS contributors
// Additional permission under AGPL-3.0 section 7: NeroFS Plugin Exception 1.0 (LICENSE-EXCEPTION.md)

//! Operation vocabulary of the model, its generator and its dispatcher.
//!
//! [`generate_op`] draws operations over a tiny name alphabet so that collisions and every error
//! of WP-1.5 §7.2 occur often. [`apply`] runs one [`Op`] on a [`Model`] and folds the result into
//! an [`Outcome`] that a property test can compare with the production VFS.

use nerofs_core::durability::Durability;
use nerofs_core::error::ErrorKind;
use nerofs_core::id::InodeId;
use nerofs_core::rand::Rng;
use nerofs_core::time::{Clock, Timestamp};

use super::{Attr, Body, DirPage, MAX_FILE_SIZE, MAX_IO, MAX_READDIR, Model, SetAttr};

/// One VFS operation with all its arguments.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Op {
    /// `lookup(dir, name)`.
    Lookup {
        /// Directory.
        dir: InodeId,
        /// Name to resolve.
        name: Vec<u8>,
    },
    /// `getattr(ino)`.
    Getattr {
        /// Inode.
        ino: InodeId,
    },
    /// `create(dir, name, mode, uid, gid)`.
    Create {
        /// Directory.
        dir: InodeId,
        /// New name.
        name: Vec<u8>,
        /// Permission bits.
        mode: u32,
        /// Owner.
        uid: u32,
        /// Group.
        gid: u32,
    },
    /// `mkdir(dir, name, mode, uid, gid)`.
    Mkdir {
        /// Directory.
        dir: InodeId,
        /// New name.
        name: Vec<u8>,
        /// Permission bits.
        mode: u32,
        /// Owner.
        uid: u32,
        /// Group.
        gid: u32,
    },
    /// `read(ino, offset, len)`.
    Read {
        /// Inode.
        ino: InodeId,
        /// Byte offset.
        offset: u64,
        /// Maximum number of bytes.
        len: u32,
    },
    /// `write(ino, offset, data, class)`.
    Write {
        /// Inode.
        ino: InodeId,
        /// Byte offset.
        offset: u64,
        /// Bytes to write.
        data: Vec<u8>,
        /// Requested durability class.
        class: Durability,
    },
    /// `setattr(ino, set)`.
    Setattr {
        /// Inode.
        ino: InodeId,
        /// Fields to set.
        set: SetAttr,
    },
    /// `unlink(dir, name)`.
    Unlink {
        /// Directory.
        dir: InodeId,
        /// Entry name.
        name: Vec<u8>,
    },
    /// `rmdir(dir, name)`.
    Rmdir {
        /// Directory.
        dir: InodeId,
        /// Entry name.
        name: Vec<u8>,
    },
    /// `rename(sdir, sname, ddir, dname)`.
    Rename {
        /// Source directory.
        sdir: InodeId,
        /// Source name.
        sname: Vec<u8>,
        /// Destination directory.
        ddir: InodeId,
        /// Destination name.
        dname: Vec<u8>,
    },
    /// `readdir(dir, after, limit)`.
    Readdir {
        /// Directory.
        dir: InodeId,
        /// Cursor: the last name of the previous page.
        after: Option<Vec<u8>>,
        /// Maximum number of entries.
        limit: u32,
    },
    /// `sync()`.
    Sync,
}

/// Result of one operation, in a form two implementations can compare for equality.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Outcome {
    /// `lookup`, `getattr`, `create`, `mkdir` and `setattr` succeeded with these attributes.
    Attr(Attr),
    /// `read` succeeded with these bytes (empty at or past the end).
    Data(Vec<u8>),
    /// `write` succeeded; the number of bytes written (0 for an empty write, which logs nothing).
    Written(u32),
    /// `readdir` succeeded with this page.
    Page(DirPage),
    /// `unlink`, `rmdir`, `rename` and `sync` succeeded.
    Done,
    /// The operation failed with this kind.
    Err(ErrorKind),
    /// The operation hit the model-only file-size cap `MAX_MATERIALIZED`; a correct VFS may
    /// succeed here, so the harness must never generate such an operation.
    ModelLimit,
}

fn fold<T>(r: Result<T, ErrorKind>, ok: impl FnOnce(T) -> Outcome) -> Outcome {
    match r {
        Ok(v) => ok(v),
        Err(k) => Outcome::Err(k),
    }
}

/// Runs `op` on `model`, reading time from `clock` once if the operation needs it.
pub fn apply(model: &mut Model, op: &Op, clock: &dyn Clock) -> Outcome {
    let hits = model.model_limit_hits();
    let outcome = dispatch(model, op, clock);
    if model.model_limit_hits() > hits {
        Outcome::ModelLimit
    } else {
        outcome
    }
}

fn dispatch(model: &mut Model, op: &Op, clock: &dyn Clock) -> Outcome {
    match op {
        Op::Lookup { dir, name } => fold(model.lookup(*dir, name), Outcome::Attr),
        Op::Getattr { ino } => fold(model.getattr(*ino), Outcome::Attr),
        Op::Create {
            dir,
            name,
            mode,
            uid,
            gid,
        } => fold(
            model.create(*dir, name, *mode, *uid, *gid, clock),
            Outcome::Attr,
        ),
        Op::Mkdir {
            dir,
            name,
            mode,
            uid,
            gid,
        } => fold(
            model.mkdir(*dir, name, *mode, *uid, *gid, clock),
            Outcome::Attr,
        ),
        Op::Read { ino, offset, len } => fold(model.read(*ino, *offset, *len), Outcome::Data),
        Op::Write {
            ino,
            offset,
            data,
            class,
        } => fold(
            model.write(*ino, *offset, data, *class, clock),
            Outcome::Written,
        ),
        Op::Setattr { ino, set } => fold(model.setattr(*ino, *set, clock), Outcome::Attr),
        Op::Unlink { dir, name } => fold(model.unlink(*dir, name, clock), |()| Outcome::Done),
        Op::Rmdir { dir, name } => fold(model.rmdir(*dir, name, clock), |()| Outcome::Done),
        Op::Rename {
            sdir,
            sname,
            ddir,
            dname,
        } => fold(model.rename(*sdir, sname, *ddir, dname, clock), |()| {
            Outcome::Done
        }),
        Op::Readdir { dir, after, limit } => {
            fold(model.readdir(*dir, after.as_deref(), *limit), Outcome::Page)
        }
        Op::Sync => fold(model.sync(), |()| Outcome::Done),
    }
}

/// Draws bounded random numbers; a failing source yields zeros instead of panicking.
struct Draw<'a> {
    rng: &'a mut dyn Rng,
}

impl Draw<'_> {
    fn below(&mut self, n: u64) -> u64 {
        if n == 0 {
            return 0;
        }
        self.rng.next_u64().unwrap_or(0) % n
    }

    fn below_usize(&mut self, n: usize) -> usize {
        usize::try_from(self.below(u64::try_from(n).unwrap_or(u64::MAX))).unwrap_or(0)
    }

    fn below_u32(&mut self, n: u32) -> u32 {
        u32::try_from(self.below(u64::from(n))).unwrap_or(0)
    }

    /// True with probability `percent` out of 100.
    fn chance(&mut self, percent: u64) -> bool {
        self.below(100) < percent
    }

    fn pick<'s, T>(&mut self, items: &'s [T]) -> Option<&'s T> {
        let i = self.below_usize(items.len());
        items.get(i)
    }
}

/// The name alphabet: heavy on collisions, with every name error of §7.1 present.
fn gen_name(d: &mut Draw<'_>) -> Vec<u8> {
    const SHORT: [&[u8]; 17] = [
        b"a", b"a", b"a", b"a", b"b", b"b", b"b", b"ab", b"ab", b"ab", b".", b"..", b"", b"a/b",
        b"a\0", b"\xff", b"a",
    ];
    if d.chance(3) {
        return vec![b'x'; 256];
    }
    d.pick(&SHORT).map(|n| n.to_vec()).unwrap_or_default()
}

/// Entries `(directory, name, child)` of every directory.
fn all_entries(m: &Model) -> Vec<(InodeId, Vec<u8>, InodeId)> {
    let mut out = Vec::new();
    for (&id, n) in &m.nodes {
        if let Body::Dir(children) = &n.body {
            for (name, &child) in children {
                out.push((id, name.clone(), child));
            }
        }
    }
    out
}

fn dir_ids(m: &Model) -> Vec<InodeId> {
    m.nodes
        .iter()
        .filter(|(_, n)| n.is_dir())
        .map(|(&id, _)| id)
        .collect()
}

fn file_ids(m: &Model) -> Vec<InodeId> {
    m.nodes
        .iter()
        .filter(|(_, n)| !n.is_dir())
        .map(|(&id, _)| id)
        .collect()
}

/// An id that is most likely missing: removed earlier or never handed out.
fn stale_id(m: &Model, d: &mut Draw<'_>) -> InodeId {
    let top = m.next.map_or(u64::MAX, InodeId::get);
    let raw = 1u64.saturating_add(d.below(top.saturating_add(3)));
    InodeId::new(raw).unwrap_or(InodeId::ROOT)
}

/// An id for an operation: mostly an id of the wanted kind, sometimes any id, sometimes stale.
fn gen_id(m: &Model, d: &mut Draw<'_>, want_dir: Option<bool>) -> InodeId {
    if d.chance(8) {
        return stale_id(m, d);
    }
    let pool = match want_dir {
        Some(true) if d.chance(90) => dir_ids(m),
        Some(false) if d.chance(85) => file_ids(m),
        _ => m.ids(),
    };
    d.pick(&pool).copied().unwrap_or(InodeId::ROOT)
}

/// A name for an operation on `dir`: half the time one that exists there.
fn gen_name_in(m: &Model, d: &mut Draw<'_>, dir: InodeId) -> Vec<u8> {
    if d.chance(50)
        && let Some(Body::Dir(children)) = m.nodes.get(&dir).map(|n| &n.body)
    {
        let names: Vec<&Vec<u8>> = children.keys().collect();
        if let Some(n) = d.pick(&names) {
            return (*n).clone();
        }
    }
    gen_name(d)
}

fn gen_mode(d: &mut Draw<'_>) -> u32 {
    if d.chance(5) {
        return 0o1_0000;
    }
    const MODES: [u32; 5] = [0o644, 0o755, 0o700, 0o7777, 0];
    d.pick(&MODES).copied().unwrap_or(0o644)
}

fn gen_timestamp(d: &mut Draw<'_>) -> Timestamp {
    let secs = i64::try_from(d.below(10_000)).unwrap_or(0);
    let nanos = d.below_u32(1_000_000_000);
    Timestamp::new(secs, nanos).unwrap_or(Timestamp::UNIX_EPOCH)
}

/// Whether directory `d` is `anc` or lies below it.
fn is_under(m: &Model, d: InodeId, anc: InodeId) -> bool {
    let mut cur = d;
    for _ in 0..=super::MAX_PARENT_STEPS {
        if cur == anc {
            return true;
        }
        if cur == InodeId::ROOT {
            return false;
        }
        match m.nodes.get(&cur).and_then(|n| n.parent) {
            Some(p) => cur = p,
            None => return false,
        }
    }
    false
}

fn gen_rename(m: &Model, d: &mut Draw<'_>) -> Op {
    let entries = all_entries(m);
    let dirs = dir_ids(m);
    let src = d.pick(&entries).cloned();
    let (Some((sdir, sname, moved)), true) = (src, d.chance(85)) else {
        // Unconstrained: collisions and errors by chance.
        let sdir = gen_id(m, d, Some(true));
        let sname = gen_name_in(m, d, sdir);
        let ddir = gen_id(m, d, Some(true));
        let dname = gen_name_in(m, d, ddir);
        return Op::Rename {
            sdir,
            sname,
            ddir,
            dname,
        };
    };
    match d.below(5) {
        // Into itself or a descendant (when the source is a directory).
        0 => {
            let inside: Vec<InodeId> = dirs
                .iter()
                .copied()
                .filter(|&x| is_under(m, x, moved))
                .collect();
            let ddir = d
                .pick(&inside)
                .copied()
                .unwrap_or_else(|| gen_id(m, d, Some(true)));
            let dname = gen_name_in(m, d, ddir);
            Op::Rename {
                sdir,
                sname,
                ddir,
                dname,
            }
        }
        // Over an existing entry (replace cases and their errors).
        1 => {
            let (ddir, dname, _) =
                d.pick(&entries)
                    .cloned()
                    .unwrap_or((InodeId::ROOT, gen_name(d), InodeId::ROOT));
            Op::Rename {
                sdir,
                sname,
                ddir,
                dname,
            }
        }
        // Same directory, new or existing name.
        2 => {
            let dname = gen_name_in(m, d, sdir);
            Op::Rename {
                sdir,
                sname,
                ddir: sdir,
                dname,
            }
        }
        // Onto the entry that names an ancestor of the source directory.
        3 => {
            let ancestors: Vec<(InodeId, Vec<u8>)> = entries
                .iter()
                .filter(|(_, _, child)| is_under(m, sdir, *child))
                .map(|(p, n, _)| (*p, n.clone()))
                .collect();
            let (ddir, dname) = d
                .pick(&ancestors)
                .cloned()
                .unwrap_or_else(|| (sdir, gen_name(d)));
            Op::Rename {
                sdir,
                sname,
                ddir,
                dname,
            }
        }
        // Another directory, a fresh-looking name.
        _ => {
            let ddir = gen_id(m, d, Some(true));
            let dname = gen_name(d);
            Op::Rename {
                sdir,
                sname,
                ddir,
                dname,
            }
        }
    }
}

/// Draws the next operation for `model`.
///
/// Names come from a small alphabet (`a`, `b`, `ab`, `.`, `..`, empty, a 256-byte name and a few
/// invalid ones); ids are mostly live, sometimes stale; sizes and offsets stay small except for a
/// few deliberate limit violations. Renames are steered towards descendants and replacements.
/// The same random stream and the same model state always give the same operation.
pub fn generate_op(rng: &mut dyn Rng, model: &Model) -> Op {
    let mut d = Draw { rng };
    match d.below(100) {
        0..=15 => {
            let dir = gen_id(model, &mut d, Some(true));
            let name = gen_name_in(model, &mut d, dir);
            Op::Create {
                dir,
                name,
                mode: gen_mode(&mut d),
                uid: d.below_u32(3),
                gid: d.below_u32(3),
            }
        }
        16..=28 => {
            let dir = gen_id(model, &mut d, Some(true));
            let name = gen_name_in(model, &mut d, dir);
            Op::Mkdir {
                dir,
                name,
                mode: gen_mode(&mut d),
                uid: d.below_u32(3),
                gid: d.below_u32(3),
            }
        }
        29..=40 => {
            let ino = gen_id(model, &mut d, Some(false));
            let len = if d.chance(1) {
                usize::try_from(MAX_IO).unwrap_or(0).saturating_add(1)
            } else {
                usize::try_from(d.below(20)).unwrap_or(0)
            };
            // Never an offset that lands in the model-only size cap: near the maximum the write
            // is empty (Ok) or ends above MAX_FILE_SIZE (InvalidArgument).
            let offset = if d.chance(2) {
                let len64 = u64::try_from(len).unwrap_or(0);
                MAX_FILE_SIZE
                    .saturating_add(1)
                    .saturating_sub(len64)
                    .saturating_add(d.below(3))
            } else if d.chance(1) {
                u64::MAX
            } else if d.chance(5) {
                d.below(65_536)
            } else {
                d.below(40)
            };
            let mut data = vec![0u8; len];
            // Oversized writes stay zero-filled: they only exercise the length check.
            if len <= 64 && d.rng.fill_bytes(&mut data).is_err() {
                data.clear();
            }
            let class = if d.chance(3) {
                Durability::ReplicatedDurable
            } else if d.chance(3) {
                Durability::RemoteDurable
            } else if d.chance(50) {
                Durability::Volatile
            } else {
                Durability::LocalDurable
            };
            Op::Write {
                ino,
                offset,
                data,
                class,
            }
        }
        41..=48 => {
            let ino = gen_id(model, &mut d, Some(false));
            let len = if d.chance(2) {
                MAX_IO.saturating_add(1)
            } else {
                d.below_u32(40)
            };
            Op::Read {
                ino,
                offset: if d.chance(5) {
                    d.below(65_536)
                } else {
                    d.below(40)
                },
                len,
            }
        }
        49..=56 => {
            let ino = gen_id(model, &mut d, Some(false));
            let size = if d.chance(40) {
                Some(if d.chance(2) {
                    MAX_FILE_SIZE.saturating_add(1)
                } else if d.chance(5) {
                    d.below(65_536)
                } else {
                    d.below(40)
                })
            } else {
                None
            };
            let mode = d.chance(30).then(|| gen_mode(&mut d));
            let atime = d.chance(20).then(|| gen_timestamp(&mut d));
            let mtime = d.chance(20).then(|| gen_timestamp(&mut d));
            Op::Setattr {
                ino,
                set: SetAttr {
                    size,
                    mode,
                    atime,
                    mtime,
                },
            }
        }
        57..=64 => {
            let dir = gen_id(model, &mut d, Some(true));
            let name = gen_name_in(model, &mut d, dir);
            Op::Unlink { dir, name }
        }
        65..=70 => {
            let dir = gen_id(model, &mut d, Some(true));
            let name = gen_name_in(model, &mut d, dir);
            Op::Rmdir { dir, name }
        }
        71..=84 => gen_rename(model, &mut d),
        85..=90 => {
            let dir = gen_id(model, &mut d, Some(true));
            let name = gen_name_in(model, &mut d, dir);
            Op::Lookup { dir, name }
        }
        91..=93 => Op::Getattr {
            ino: gen_id(model, &mut d, None),
        },
        94..=98 => {
            let dir = gen_id(model, &mut d, Some(true));
            let after = d.chance(50).then(|| gen_name_in(model, &mut d, dir));
            let limit = match d.below(40) {
                0 => 0,
                1 => MAX_READDIR.saturating_add(1),
                2 => MAX_READDIR,
                _ => d.below_u32(5).saturating_add(1),
            };
            Op::Readdir { dir, after, limit }
        }
        _ => Op::Sync,
    }
}
