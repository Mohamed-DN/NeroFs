// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Mohamed-DN and NeroFS contributors
// Additional permission under AGPL-3.0 section 7: NeroFS Plugin Exception 1.0 (LICENSE-EXCEPTION.md)

//! Operation vocabulary of the model, its generator and its dispatcher.
//!
//! [`generate_call`] draws a caller (a principal from a small pool) and an operation over a tiny
//! name alphabet so that collisions and every error of WP-1.5 §7.2 and R-MB3-9 occur often.
//! [`apply`] runs one [`Call`] on a [`Model`] and folds the result into an [`Outcome`] that a
//! property test can compare with the production VFS.

use nerofs_core::durability::Durability;
use nerofs_core::error::ErrorKind;
use nerofs_core::id::InodeId;
use nerofs_core::principal::{AccessMask, Principal};
use nerofs_core::rand::Rng;
use nerofs_core::time::{Clock, Timestamp};

use super::{
    Attr, Body, DirPage, MAX_FILE_SIZE, MAX_IO, MAX_READDIR, Model, SetAttr, SetTime, verifier_of,
};

/// One VFS operation with all its arguments (the caller is in [`Call`]).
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
    /// `access(ino, mask)`.
    Access {
        /// Inode.
        ino: InodeId,
        /// Rights asked for.
        mask: AccessMask,
    },
    /// `create(dir, name, mode)`.
    Create {
        /// Directory.
        dir: InodeId,
        /// New name.
        name: Vec<u8>,
        /// Permission bits.
        mode: u32,
    },
    /// `mkdir(dir, name, mode)`.
    Mkdir {
        /// Directory.
        dir: InodeId,
        /// New name.
        name: Vec<u8>,
        /// Permission bits.
        mode: u32,
    },
    /// `create_exclusive(dir, name, mode, verifier)`.
    CreateExcl {
        /// Directory.
        dir: InodeId,
        /// New name.
        name: Vec<u8>,
        /// Permission bits.
        mode: u32,
        /// The client's verifier.
        verifier: [u8; 8],
    },
    /// `symlink(dir, name, target)`.
    Symlink {
        /// Directory.
        dir: InodeId,
        /// New name.
        name: Vec<u8>,
        /// Link target.
        target: Vec<u8>,
    },
    /// `readlink(ino)`.
    Readlink {
        /// Inode.
        ino: InodeId,
    },
    /// `link(ino, dir, name)`.
    Link {
        /// The existing inode.
        ino: InodeId,
        /// Directory of the new name.
        dir: InodeId,
        /// New name.
        name: Vec<u8>,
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
    /// `readdir(dir, cookie, verifier, limit)`.
    Readdir {
        /// Directory.
        dir: InodeId,
        /// Cursor: 0 or the cookie of the last entry of the previous page.
        cookie: u64,
        /// The verifier of the previous page (ignored with cookie 0).
        verifier: u64,
        /// Maximum number of entries.
        limit: u32,
    },
    /// `sync()`.
    Sync,
}

/// One call: who calls and what.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Call {
    /// The caller.
    pub who: Principal,
    /// The operation.
    pub op: Op,
}

/// Result of one operation, in a form two implementations can compare for equality.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Outcome {
    /// `lookup`, `getattr`, `create`, `mkdir`, `symlink`, `link` and `setattr` succeeded with
    /// these attributes.
    Attr(Attr),
    /// `create_exclusive` succeeded: the attributes and whether the file was created.
    Created(Attr, bool),
    /// `read` succeeded with these bytes (empty at or past the end).
    Data(Vec<u8>),
    /// `readlink` succeeded with this target.
    Target(Vec<u8>),
    /// `access` succeeded with this granted subset.
    Granted(AccessMask),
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

/// Runs `call` on `model`, reading time from `clock` once if the operation needs it.
pub fn apply(model: &mut Model, call: &Call, clock: &dyn Clock) -> Outcome {
    let hits = model.model_limit_hits();
    let outcome = dispatch(model, &call.who, &call.op, clock);
    if model.model_limit_hits() > hits {
        Outcome::ModelLimit
    } else {
        outcome
    }
}

fn dispatch(model: &mut Model, p: &Principal, op: &Op, clock: &dyn Clock) -> Outcome {
    match op {
        Op::Lookup { dir, name } => fold(model.lookup(p, *dir, name), Outcome::Attr),
        Op::Getattr { ino } => fold(model.getattr(*ino), Outcome::Attr),
        Op::Access { ino, mask } => fold(model.access(p, *ino, *mask), Outcome::Granted),
        Op::Create { dir, name, mode } => {
            fold(model.create(p, *dir, name, *mode, clock), Outcome::Attr)
        }
        Op::Mkdir { dir, name, mode } => {
            fold(model.mkdir(p, *dir, name, *mode, clock), Outcome::Attr)
        }
        Op::CreateExcl {
            dir,
            name,
            mode,
            verifier,
        } => fold(
            model.create_exclusive(p, *dir, name, *mode, *verifier, clock),
            |(a, c)| Outcome::Created(a, c),
        ),
        Op::Symlink { dir, name, target } => {
            fold(model.symlink(p, *dir, name, target, clock), Outcome::Attr)
        }
        Op::Readlink { ino } => fold(model.readlink(*ino), Outcome::Target),
        Op::Link { ino, dir, name } => fold(model.link(p, *ino, *dir, name, clock), Outcome::Attr),
        Op::Read { ino, offset, len } => fold(model.read(p, *ino, *offset, *len), Outcome::Data),
        Op::Write {
            ino,
            offset,
            data,
            class,
        } => fold(
            model.write(p, *ino, *offset, data, *class, clock),
            Outcome::Written,
        ),
        Op::Setattr { ino, set } => fold(model.setattr(p, *ino, *set, clock), Outcome::Attr),
        Op::Unlink { dir, name } => fold(model.unlink(p, *dir, name, clock), |()| Outcome::Done),
        Op::Rmdir { dir, name } => fold(model.rmdir(p, *dir, name, clock), |()| Outcome::Done),
        Op::Rename {
            sdir,
            sname,
            ddir,
            dname,
        } => fold(model.rename(p, *sdir, sname, *ddir, dname, clock), |()| {
            Outcome::Done
        }),
        Op::Readdir {
            dir,
            cookie,
            verifier,
            limit,
        } => fold(
            model.readdir(p, *dir, *cookie, *verifier, *limit),
            Outcome::Page,
        ),
        Op::Sync => fold(model.sync(), |()| Outcome::Done),
    }
}

/// The callers the generator draws from: uid 0, an owner, a member of the owner's group, an
/// unrelated user, and a user that reaches the owner's group through a supplementary group.
#[must_use]
pub fn principal_pool() -> Vec<Principal> {
    let mk = |uid, gid, groups: &[u32]| {
        Principal::new(uid, gid, groups).unwrap_or_else(|_| Principal::root())
    };
    vec![
        Principal::root(),
        mk(1000, 100, &[]),
        mk(1001, 100, &[]),
        mk(2000, 200, &[]),
        mk(1002, 300, &[100]),
    ]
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

/// Entries `(directory, name, child, cookie)` of every directory.
fn all_entries(m: &Model) -> Vec<(InodeId, Vec<u8>, InodeId, u64)> {
    let mut out = Vec::new();
    for (&id, n) in &m.nodes {
        if let Body::Dir(children) = &n.body {
            for (name, e) in children {
                out.push((id, name.clone(), e.ino, e.cookie));
            }
        }
    }
    out
}

/// Entries `(directory, name, child)` of non-directories that have more than one name.
fn multi_link_entries(m: &Model) -> Vec<(InodeId, Vec<u8>, InodeId)> {
    all_entries(m)
        .into_iter()
        .filter(|(_, _, child, _)| {
            m.nodes
                .get(child)
                .is_some_and(|n| !n.is_dir() && n.nlink > 1)
        })
        .map(|(dir, name, child, _)| (dir, name, child))
        .collect()
}

/// A valid name that does not exist in `dir` (a fresh one when the alphabet is used up).
fn free_name_in(m: &Model, d: &mut Draw<'_>, dir: InodeId) -> Vec<u8> {
    let taken = |n: &[u8]| match m.nodes.get(&dir).map(|x| &x.body) {
        Some(Body::Dir(children)) => children.contains_key(n),
        _ => false,
    };
    for _ in 0..4 {
        let n = format!("n{}", d.below(30)).into_bytes();
        if !taken(&n) {
            return n;
        }
    }
    gen_name(d)
}

fn dir_ids(m: &Model) -> Vec<InodeId> {
    m.nodes
        .iter()
        .filter(|(_, n)| n.is_dir())
        .map(|(&id, _)| id)
        .collect()
}

fn nondir_ids(m: &Model) -> Vec<InodeId> {
    m.nodes
        .iter()
        .filter(|(_, n)| !n.is_dir())
        .map(|(&id, _)| id)
        .collect()
}

fn regular_ids(m: &Model) -> Vec<InodeId> {
    m.nodes
        .iter()
        .filter(|(_, n)| matches!(n.body, Body::File(_)))
        .map(|(&id, _)| id)
        .collect()
}

fn symlink_ids(m: &Model) -> Vec<InodeId> {
    m.nodes
        .iter()
        .filter(|(_, n)| matches!(n.body, Body::Link(_)))
        .map(|(&id, _)| id)
        .collect()
}

/// An id that is most likely missing: removed earlier or never handed out.
fn stale_id(m: &Model, d: &mut Draw<'_>) -> InodeId {
    let top = m.next.map_or(u64::MAX, InodeId::get);
    let raw = 1u64.saturating_add(d.below(top.saturating_add(3)));
    InodeId::new(raw).unwrap_or(InodeId::ROOT)
}

/// What kind of inode an id is wanted for.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Want {
    Dir,
    /// Mostly regular files (read, write, setattr size).
    File,
    /// Mostly symbolic links.
    Link,
    /// Mostly files and symlinks (hard link targets).
    NonDir,
    Any,
}

/// An id for an operation: mostly an id of the wanted kind, sometimes any id, sometimes stale.
fn gen_id(m: &Model, d: &mut Draw<'_>, want: Want) -> InodeId {
    if d.chance(8) {
        return stale_id(m, d);
    }
    let pool = match want {
        Want::Dir if d.chance(90) => dir_ids(m),
        Want::File if d.chance(85) => regular_ids(m),
        Want::Link if d.chance(85) => symlink_ids(m),
        Want::NonDir if d.chance(90) => nondir_ids(m),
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
    const MODES: [u32; 14] = [
        0o644, 0o755, 0o700, 0o7777, 0, 0o777, 0o777, 0o1777, 0o770, 0o2755, 0o4755, 0o070, 0o007,
        0o640,
    ];
    d.pick(&MODES).copied().unwrap_or(0o644)
}

fn gen_timestamp(d: &mut Draw<'_>) -> Timestamp {
    let secs = i64::try_from(d.below(10_000)).unwrap_or(0);
    let nanos = d.below_u32(1_000_000_000);
    Timestamp::new(secs, nanos).unwrap_or(Timestamp::UNIX_EPOCH)
}

fn gen_set_time(d: &mut Draw<'_>) -> SetTime {
    if d.chance(50) {
        SetTime::Now
    } else {
        SetTime::At(gen_timestamp(d))
    }
}

fn gen_target(d: &mut Draw<'_>) -> Vec<u8> {
    match d.below(100) {
        0..=3 => Vec::new(),
        4..=7 => b"a\0b".to_vec(),
        8..=10 => vec![b'x'; 4096],
        11..=13 => vec![b'x'; 4097],
        14..=20 => b"/etc/passwd".to_vec(),
        _ => {
            const T: [&[u8]; 5] = [b"a", b"../b", b"a/b/c", b"..", b"\xff\xfe"];
            d.pick(&T).map(|t| t.to_vec()).unwrap_or_default()
        }
    }
}

fn gen_owner(d: &mut Draw<'_>) -> u32 {
    const IDS: [u32; 7] = [0, 100, 200, 300, 1000, 1001, 2000];
    d.pick(&IDS).copied().unwrap_or(0)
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
    // Over a name of a file with other links (G2 M-9): the replaced inode survives.
    let multi = multi_link_entries(m);
    if d.chance(45)
        && let Some((ddir, dname, victim)) = d.pick(&multi).cloned()
    {
        let movable: Vec<_> = entries
            .iter()
            .filter(|(_, _, child, _)| {
                *child != victim && m.nodes.get(child).is_some_and(|n| !n.is_dir())
            })
            .cloned()
            .collect();
        if let Some((sdir, sname, _, _)) = d.pick(&movable).cloned() {
            return Op::Rename {
                sdir,
                sname,
                ddir,
                dname,
            };
        }
    }
    let dirs = dir_ids(m);
    let src = d.pick(&entries).cloned();
    let (Some((sdir, sname, moved, _)), true) = (src, d.chance(85)) else {
        // Unconstrained: collisions and errors by chance.
        let sdir = gen_id(m, d, Want::Dir);
        let sname = gen_name_in(m, d, sdir);
        let ddir = gen_id(m, d, Want::Dir);
        let dname = gen_name_in(m, d, ddir);
        return Op::Rename {
            sdir,
            sname,
            ddir,
            dname,
        };
    };
    match d.below(7) {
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
                .unwrap_or_else(|| gen_id(m, d, Want::Dir));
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
            // Half the time onto a non-empty directory, so DirectoryNotEmpty is common.
            let full: Vec<_> = entries
                .iter()
                .filter(|(_, _, child, _)| m.dir_entries(*child).is_some_and(|e| !e.is_empty()))
                .cloned()
                .collect();
            let pool = if d.chance(50) && !full.is_empty() {
                &full
            } else {
                &entries
            };
            let (ddir, dname, _, _) =
                d.pick(pool)
                    .cloned()
                    .unwrap_or((InodeId::ROOT, gen_name(d), InodeId::ROOT, 0));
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
                .filter(|(_, _, child, _)| is_under(m, sdir, *child))
                .map(|(p, n, _, _)| (*p, n.clone()))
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
        // Onto another name of the same inode (two hard links): a no-op.
        4 | 5 => {
            let twins: Vec<(InodeId, Vec<u8>)> = entries
                .iter()
                .filter(|(_, _, child, _)| *child == moved)
                .map(|(p, n, _, _)| (*p, n.clone()))
                .collect();
            let (ddir, dname) = d
                .pick(&twins)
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
            let ddir = gen_id(m, d, Want::Dir);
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

fn gen_readdir(m: &Model, d: &mut Draw<'_>) -> Op {
    let dir = gen_id(m, d, Want::Dir);
    let entries: Vec<u64> = all_entries(m)
        .into_iter()
        .filter(|(p, _, _, _)| *p == dir)
        .map(|(_, _, _, c)| c)
        .collect();
    let cookie = match d.below(10) {
        0..=3 => 0,
        4..=7 => d.pick(&entries).copied().unwrap_or(0),
        // A cookie that may belong to a removed entry, or to none.
        _ => d.below(40),
    };
    let right = m.nodes.get(&dir).map_or(0, |n| verifier_of(dir, n.btime));
    let verifier = match d.below(10) {
        0..=7 => right,
        8 => right ^ 1,
        _ => 0,
    };
    let limit = match d.below(40) {
        0 => 0,
        1 => MAX_READDIR.saturating_add(1),
        2 => MAX_READDIR,
        _ => d.below_u32(4).saturating_add(1),
    };
    Op::Readdir {
        dir,
        cookie,
        verifier,
        limit,
    }
}

/// Draws the next call for `model`.
///
/// The caller comes from [`principal_pool`] (uid 0 30 % of the time). Names come from a small
/// alphabet (`a`, `b`, `ab`, `.`, `..`, empty, a 256-byte name and a few invalid ones); ids are
/// mostly live, sometimes stale; sizes and offsets stay small except for a few deliberate limit
/// violations. Renames are steered towards descendants, replacements and twin hard links. The
/// same random stream and the same model state always give the same call.
pub fn generate_call(rng: &mut dyn Rng, model: &Model) -> Call {
    let pool = principal_pool();
    let mut d = Draw { rng };
    let who = match d.below(100) {
        0..=29 => pool.first(),
        30..=54 => pool.get(1),
        55..=69 => pool.get(2),
        70..=84 => pool.get(3),
        _ => pool.get(4),
    }
    .cloned()
    .unwrap_or_else(Principal::root);
    let op = generate_op(&mut d, model);
    Call { who, op }
}

fn generate_op(d: &mut Draw<'_>, model: &Model) -> Op {
    match d.below(100) {
        0..=8 => {
            let dir = gen_id(model, d, Want::Dir);
            let name = gen_name_in(model, d, dir);
            Op::Create {
                dir,
                name,
                mode: gen_mode(d),
            }
        }
        9..=15 => {
            let dir = gen_id(model, d, Want::Dir);
            let name = gen_name_in(model, d, dir);
            Op::Mkdir {
                dir,
                name,
                mode: gen_mode(d),
            }
        }
        16..=21 => {
            let dir = gen_id(model, d, Want::Dir);
            let name = gen_name_in(model, d, dir);
            let v = u8::try_from(d.below(3)).unwrap_or(0).saturating_add(1);
            Op::CreateExcl {
                dir,
                name,
                mode: gen_mode(d),
                verifier: [v; 8],
            }
        }
        22..=27 => {
            let dir = gen_id(model, d, Want::Dir);
            let name = gen_name_in(model, d, dir);
            Op::Symlink {
                dir,
                name,
                target: gen_target(d),
            }
        }
        28..=34 => {
            let ino = gen_id(model, d, Want::NonDir);
            let dir = gen_id(model, d, Want::Dir);
            // Mostly a name that is free, so the link has a chance to succeed (G2 M-9).
            let name = if d.chance(60) {
                free_name_in(model, d, dir)
            } else {
                gen_name_in(model, d, dir)
            };
            Op::Link { ino, dir, name }
        }
        35..=40 => Op::Readlink {
            ino: gen_id(model, d, Want::Link),
        },
        41..=47 => {
            let ino = gen_id(model, d, Want::File);
            let len = if d.chance(1) {
                usize::try_from(MAX_IO).unwrap_or(0).saturating_add(1)
            } else {
                usize::try_from(d.below(20)).unwrap_or(0)
            };
            // Never an offset that lands in the model-only size cap: near the maximum the write
            // is empty (Ok) or ends above MAX_FILE_SIZE (FileTooLarge).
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
        48..=52 => {
            let ino = gen_id(model, d, Want::File);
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
        53..=61 => {
            let ino = gen_id(model, d, Want::Any);
            let size = if d.chance(25) {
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
            let mode = d.chance(70).then(|| gen_mode(d));
            let uid = d.chance(35).then(|| gen_owner(d));
            let gid = d.chance(35).then(|| gen_owner(d));
            let atime = d.chance(15).then(|| gen_set_time(d));
            let mtime = d.chance(15).then(|| gen_set_time(d));
            Op::Setattr {
                ino,
                set: SetAttr {
                    size,
                    mode,
                    uid,
                    gid,
                    atime,
                    mtime,
                },
            }
        }
        62..=67 => {
            // A third of the unlinks name a file with other links, so the survivor image is
            // exercised (G2 M-9).
            let multi = multi_link_entries(model);
            if d.chance(35)
                && let Some((dir, name, _)) = d.pick(&multi).cloned()
            {
                return Op::Unlink { dir, name };
            }
            let dir = gen_id(model, d, Want::Dir);
            let name = gen_name_in(model, d, dir);
            Op::Unlink { dir, name }
        }
        68..=71 => {
            let dir = gen_id(model, d, Want::Dir);
            let name = gen_name_in(model, d, dir);
            Op::Rmdir { dir, name }
        }
        72..=80 => gen_rename(model, d),
        81..=85 => {
            let dir = gen_id(model, d, Want::Dir);
            let name = gen_name_in(model, d, dir);
            Op::Lookup { dir, name }
        }
        86 => Op::Getattr {
            ino: gen_id(model, d, Want::Any),
        },
        87..=92 => Op::Access {
            ino: gen_id(model, d, Want::Any),
            mask: AccessMask::from_bits(d.below_u32(0x40)),
        },
        93..=98 => gen_readdir(model, d),
        _ => Op::Sync,
    }
}
