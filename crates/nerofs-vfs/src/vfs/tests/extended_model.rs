// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Mohamed-DN and NeroFS contributors
// Additional permission under AGPL-3.0 section 7: NeroFS Plugin Exception 1.0 (LICENSE-EXCEPTION.md)

//! Random sequences and random crashes of the operations that the reference model of `prop.rs`
//! and `crash.rs` does not know: special files, extended attributes, holes, preallocation, open
//! and removed files, ACLs and the switch of the semantic profile (`T-P1`, `T-C1`, exit criterion
//! E1). Creations, writes, truncations, links, renames and removals run between them, and every
//! operation has at least 5 % of the weight.
//!
//! The small model here is written from the documented rules, not from the implementation. It is
//! consulted while a sequence is generated, so the calls of a sequence depend on its seed alone.
//!
//! - `extended_ops_agree_with_their_model`: results, and everything a client can see, after every
//!   step and after a clean reopen.
//! - `extended_ops_crash_sweep`: the same sequences cut off at a random I/O call. What is found is
//!   exactly the state before or after the interrupted operation, and an acknowledged one is there.
//!
//! Both run on the native and on the object data plane, with and without encryption.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;
use std::time::Duration;

use nerofs_core::durability::Durability;
use nerofs_core::id::InodeId;
use nerofs_core::rand::{Rng, SeededRng};
use nerofs_core::{ErrorKind, Result};
use nerofs_journal::dir::JournalDir;
use nerofs_metadata::acl::{AceMask, AceWho, Acl, AclFidelity};
use nerofs_metadata::engine::MetadataEngine;
use nerofs_metadata::mem::MemEngine;
use nerofs_metadata::profile::SemanticProfile;
use nerofs_metadata::schema::{FileType, PREFIX_ACL, PREFIX_ORPHAN, PREFIX_XATTR, XattrNamespace};

use super::crash::{Stack, TVfs};
use super::object_crash::{Death, ObjStack, ObjVfs, eager_gc, make_crypto};
use super::wp24c::{allow, count_prefix};
use super::{engine_counts, env_count, manual_options, root};
use crate::crypto::DatasetCrypto;
use crate::data::DataStore;
use crate::state::{LockOwner, OpenId, ProtocolKind, ShareAccess, ShareMode};
use crate::vfs::{Attr, SetAttr, SetXattrFlags, SpecialFileKind, Vfs, VfsOptions};

const NAMES: [&str; 7] = ["a", "A", "b", "c", "C", "d", "e"];
const XATTRS: [&str; 4] = ["k", "K", "long name of an attribute", "v"];

/// Number of a node in the order of creation; node 0 is the root, node 1 its directory `sub`.
type Node = usize;

#[derive(Debug, Clone)]
enum Op {
    Create(Node, &'static str),
    Mknod(Node, &'static str, SpecialFileKind, Option<u64>),
    Write(Node, u64, usize, u8),
    Truncate(Node, u64),
    Punch(Node, u64, u64),
    Allocate(Node, u64, u64),
    SetXattr(Node, XattrNamespace, &'static str, usize, u8, SetXattrFlags),
    RemoveXattr(Node, XattrNamespace, &'static str),
    Open(Node),
    Close(usize),
    SetAcl(Node, Acl),
    DeleteAcl(Node),
    Switch(SemanticProfile),
    Link(Node, Node, &'static str),
    Rename(Node, &'static str, Node, &'static str),
    Unlink(Node, &'static str),
    // No operation of a client: what the server does by itself, and a restart.
    Apply,
    Checkpoint,
    Collect,
    Drain,
    Reopen,
}

impl Op {
    fn name(&self) -> &'static str {
        match self {
            Self::Create(..) => "create",
            Self::Mknod(..) => "mknod",
            Self::Write(..) => "write",
            Self::Truncate(..) => "truncate",
            Self::Punch(..) => "punch_hole",
            Self::Allocate(..) => "allocate",
            Self::SetXattr(..) => "setxattr",
            Self::RemoveXattr(..) => "removexattr",
            Self::Open(..) => "open",
            Self::Close(..) => "close",
            Self::SetAcl(..) => "setacl",
            Self::DeleteAcl(..) => "deleteacl",
            Self::Switch(..) => "switch_profile",
            Self::Link(..) => "link",
            Self::Rename(..) => "rename",
            Self::Unlink(..) => "unlink",
            Self::Apply | Self::Checkpoint | Self::Collect | Self::Drain | Self::Reopen => {
                "maintenance"
            }
        }
    }
}

/// The operations whose names a sweep must have hit.
const KINDS: [&str; 16] = [
    "create",
    "mknod",
    "write",
    "truncate",
    "punch_hole",
    "allocate",
    "setxattr",
    "removexattr",
    "open",
    "close",
    "setacl",
    "deleteacl",
    "switch_profile",
    "link",
    "rename",
    "unlink",
];

/// What a client sees of one file, without times and counters.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Content {
    file_type: FileType,
    mode: u32,
    nlink: u32,
    rdev: Option<u64>,
    data: Vec<u8>,
    xattrs: BTreeMap<(u8, Vec<u8>), Vec<u8>>,
    acl: Option<Acl>,
}

fn content(file_type: FileType, mode: u32, rdev: Option<u64>) -> Content {
    Content {
        file_type,
        mode,
        nlink: 1,
        rdev,
        data: Vec::new(),
        xattrs: BTreeMap::new(),
        acl: None,
    }
}

#[derive(Debug, Clone)]
struct Model {
    profile: SemanticProfile,
    /// Directory and stored name to node.
    names: BTreeMap<(Node, String), Node>,
    /// Every file ever created; `None` once it is gone.
    nodes: Vec<Option<Content>>,
    /// Every handle ever opened and whether it still is.
    opens: Vec<(Node, bool)>,
    /// The first handle after the last restart. Nobody holds an older one, and their numbers are
    /// given out again.
    fresh: usize,
}

impl Model {
    fn new(profile: SemanticProfile) -> Self {
        let dirs = [3, 2].map(|nlink| {
            let mut dir = content(FileType::Directory, 0o755, None);
            dir.nlink = nlink;
            Some(dir)
        });
        Self {
            profile,
            names: BTreeMap::new(),
            nodes: dirs.to_vec(),
            opens: Vec::new(),
            fresh: 0,
        }
    }

    fn same(&self, a: &str, b: &str) -> bool {
        match self.profile {
            SemanticProfile::Mixed => a.eq_ignore_ascii_case(b),
            _ => a == b,
        }
    }

    /// The stored name and the node that `name` means in `dir`.
    fn find(&self, dir: Node, name: &str) -> Option<(String, Node)> {
        self.names
            .iter()
            .find(|((d, n), _)| *d == dir && self.same(n, name))
            .map(|((_, n), node)| (n.clone(), *node))
    }

    fn is_open(&self, node: Node) -> bool {
        self.opens.iter().any(|(n, open)| *n == node && *open)
    }

    fn file(&mut self, node: Node) -> std::result::Result<&mut Content, ErrorKind> {
        let c = self.nodes[node].as_mut().ok_or(ErrorKind::Stale)?;
        match c.file_type {
            FileType::Regular => Ok(c),
            FileType::Directory => Err(ErrorKind::IsADirectory),
            _ => Err(ErrorKind::InvalidArgument),
        }
    }

    /// A file that still has a name.
    fn named(&mut self, node: Node) -> std::result::Result<&mut Content, ErrorKind> {
        self.nodes[node]
            .as_mut()
            .filter(|c| c.nlink > 0)
            .ok_or(ErrorKind::Stale)
    }

    fn add(&mut self, dir: Node, name: &str, c: Content) -> std::result::Result<(), ErrorKind> {
        if self.find(dir, name).is_some() {
            return Err(ErrorKind::AlreadyExists);
        }
        self.nodes.push(Some(c));
        let node = self.nodes.len() - 1;
        self.names.insert((dir, name.to_owned()), node);
        Ok(())
    }

    fn drop_name(&mut self, node: Node) {
        let open = self.is_open(node);
        let c = self.nodes[node].as_mut().unwrap();
        c.nlink -= 1;
        if c.nlink == 0 && !open {
            self.nodes[node] = None;
        }
    }

    /// Nobody has a file open after a restart, so files without a name are gone.
    fn restart(&mut self) {
        self.opens.iter_mut().for_each(|o| o.1 = false);
        self.fresh = self.opens.len();
        for n in &mut self.nodes {
            if n.as_ref().is_some_and(|c| c.nlink == 0) {
                *n = None;
            }
        }
    }

    fn apply(&mut self, op: &Op) -> std::result::Result<(), ErrorKind> {
        match op {
            Op::Create(dir, name) => {
                self.add(*dir, name, content(FileType::Regular, 0o644, None))?;
            }
            Op::Mknod(dir, name, kind, rdev) => {
                self.add(*dir, name, content(type_of(*kind), 0o600, *rdev))?;
            }
            Op::Write(node, offset, len, byte) => {
                let (at, c) = (*offset as usize, self.file(*node)?);
                if c.data.len() < at + len {
                    c.data.resize(at + len, 0);
                }
                c.data[at..at + len].fill(*byte);
            }
            Op::Truncate(node, size) => self.file(*node)?.data.resize(*size as usize, 0),
            Op::Punch(node, offset, len) => {
                let c = self.file(*node)?;
                let end = c.data.len().min((offset + len) as usize);
                let at = end.min(*offset as usize);
                c.data[at..end].fill(0);
            }
            Op::Allocate(node, offset, len) => {
                let c = self.file(*node)?;
                let size = c.data.len().max((offset + len) as usize);
                c.data.resize(size, 0);
            }
            Op::SetXattr(node, ns, name, len, byte, flags) => {
                let (c, key) = (self.named(*node)?, xattr_key(*ns, name));
                match flags {
                    SetXattrFlags::Create if c.xattrs.contains_key(&key) => {
                        return Err(ErrorKind::AlreadyExists);
                    }
                    SetXattrFlags::Replace if !c.xattrs.contains_key(&key) => {
                        return Err(ErrorKind::NotFound);
                    }
                    _ => {}
                }
                c.xattrs.insert(key, vec![*byte; *len]);
            }
            Op::RemoveXattr(node, ns, name) => {
                let c = self.named(*node)?;
                c.xattrs
                    .remove(&xattr_key(*ns, name))
                    .ok_or(ErrorKind::NotFound)?;
            }
            Op::Open(node) => {
                self.file(*node)?;
                self.named(*node)?;
                self.opens.push((*node, true));
            }
            Op::Close(slot) => {
                let (node, open) = self.opens[*slot];
                if !open {
                    return Err(ErrorKind::NotFound);
                }
                self.opens[*slot].1 = false;
                if self.nodes[node].as_ref().is_some_and(|c| c.nlink == 0) && !self.is_open(node) {
                    self.nodes[node] = None;
                }
            }
            Op::SetAcl(node, acl) => {
                let c = self.named(*node)?;
                c.mode = acl.to_mode();
                c.acl = Some(acl.clone());
            }
            Op::DeleteAcl(node) => {
                self.named(*node)?.acl.take().ok_or(ErrorKind::NotFound)?;
            }
            Op::Switch(to) => {
                let keys: BTreeSet<(Node, String)> = self
                    .names
                    .keys()
                    .map(|(d, n)| (*d, n.to_ascii_lowercase()))
                    .collect();
                if *to == SemanticProfile::Mixed && keys.len() < self.names.len() {
                    return Err(ErrorKind::AlreadyExists);
                }
                self.profile = *to;
            }
            Op::Link(node, dir, name) => {
                // A node that is gone comes first, then the name, then a file without a name.
                self.nodes[*node].as_ref().ok_or(ErrorKind::Stale)?;
                if self.find(*dir, name).is_some() {
                    return Err(ErrorKind::AlreadyExists);
                }
                let c = self.named(*node)?;
                if c.file_type == FileType::Directory {
                    return Err(ErrorKind::IsADirectory);
                }
                c.nlink += 1;
                self.names.insert((*dir, (*name).to_owned()), *node);
            }
            Op::Rename(sdir, sname, ddir, dname) => {
                let (from, node) = self.find(*sdir, sname).ok_or(ErrorKind::NotFound)?;
                if let Some((to, target)) = self.find(*ddir, dname) {
                    let itself = (sdir, &from) == (ddir, &to);
                    if target == node && !itself {
                        return Ok(());
                    }
                    if target != node {
                        let c = self.nodes[target].as_ref().unwrap();
                        if c.nlink == 1 && self.is_open(target) {
                            return Err(ErrorKind::PermissionDenied);
                        }
                        self.names.remove(&(*ddir, to));
                        self.drop_name(target);
                    }
                }
                self.names.remove(&(*sdir, from));
                self.names.insert((*ddir, (*dname).to_owned()), node);
            }
            Op::Unlink(dir, name) => {
                let (stored, node) = self.find(*dir, name).ok_or(ErrorKind::NotFound)?;
                self.names.remove(&(*dir, stored));
                self.drop_name(node);
            }
            Op::Reopen => self.restart(),
            Op::Apply | Op::Checkpoint | Op::Collect | Op::Drain => {}
        }
        Ok(())
    }
}

fn type_of(kind: SpecialFileKind) -> FileType {
    match kind {
        SpecialFileKind::Fifo => FileType::Fifo,
        SpecialFileKind::Socket => FileType::Socket,
        SpecialFileKind::CharDevice => FileType::CharDevice,
        SpecialFileKind::BlockDevice => FileType::BlockDevice,
    }
}

/// Names of SMB attributes ignore case and are kept in capitals (PC-50).
fn xattr_key(ns: XattrNamespace, name: &str) -> (u8, Vec<u8>) {
    let name = match ns {
        XattrNamespace::Ea => name.to_ascii_uppercase(),
        _ => name.to_owned(),
    };
    (ns.as_u8(), name.into_bytes())
}

struct Dice(SeededRng);

impl Dice {
    fn below(&mut self, n: u64) -> u64 {
        self.0.next_u64().unwrap() % n.max(1)
    }

    fn of<T: Copy>(&mut self, all: &[T]) -> T {
        all[self.below(all.len() as u64) as usize]
    }

    fn dir(&mut self) -> Node {
        self.below(2) as Node
    }

    /// Mostly an existing entry, sometimes in the other case.
    fn entry(&mut self, m: &Model) -> (Node, &'static str) {
        let all: Vec<_> = m.names.keys().collect();
        if all.is_empty() || self.below(8) == 0 {
            return (self.dir(), self.of(&NAMES));
        }
        let (dir, name) = self.of(&all);
        let same: Vec<_> = NAMES
            .iter()
            .filter(|n| n.eq_ignore_ascii_case(name))
            .copied()
            .collect();
        let exact = same.iter().find(|n| **n == name.as_str()).unwrap();
        let other = m.profile == SemanticProfile::Mixed && self.below(3) == 0;
        (*dir, if other { self.of(&same) } else { exact })
    }

    /// Mostly a file that `good` likes, sometimes any.
    fn node(&mut self, m: &Model, good: impl Fn(&Content) -> bool) -> Node {
        let live = |n: &Node| m.nodes[*n].is_some();
        let all: Vec<Node> = (1..m.nodes.len()).filter(live).collect();
        let fit: Vec<Node> = all
            .iter()
            .copied()
            .filter(|n| m.nodes[*n].as_ref().is_some_and(&good))
            .collect();
        if fit.is_empty() || self.below(12) == 0 {
            self.of(&all)
        } else {
            self.of(&fit)
        }
    }

    fn acl(&mut self) -> Acl {
        // Everybody may read and write, so that nothing here depends on the rights of root.
        let mut aces = vec![allow(
            AceWho::Everyone,
            AceMask::READ_DATA.union(AceMask::WRITE_DATA),
        )];
        for _ in 0..self.below(4) {
            let who = AceWho::Uid(1000 + self.below(5) as u32);
            aces.push(allow(who, self.of(&[AceMask::READ_DATA, AceMask::EXECUTE])));
        }
        Acl::new(aces).unwrap()
    }

    fn op(&mut self, m: &Model) -> Op {
        let regular = |c: &Content| c.file_type == FileType::Regular;
        let named_file = |c: &Content| c.file_type == FileType::Regular && c.nlink > 0;
        let named = |c: &Content| c.nlink > 0;
        let byte = 1 + self.below(250) as u8;
        // The weights add up to 126. Without an open file a close becomes an open, and
        // the smallest share is 7: more than 5 % each (T-P1).
        match self.below(126) {
            0..7 => Op::Create(self.dir(), self.of(&NAMES)),
            7..14 => {
                let kind = self.of(&[
                    SpecialFileKind::Fifo,
                    SpecialFileKind::Socket,
                    SpecialFileKind::CharDevice,
                    SpecialFileKind::BlockDevice,
                ]);
                let device = matches!(
                    kind,
                    SpecialFileKind::CharDevice | SpecialFileKind::BlockDevice
                );
                let rdev = device.then(|| self.below(1 << 20));
                Op::Mknod(self.dir(), self.of(&NAMES), kind, rdev)
            }
            14..22 => {
                let (at, len) = (self.below(20_000), 1 + self.below(6000) as usize);
                Op::Write(self.node(m, regular), at, len, byte)
            }
            22..29 => Op::Truncate(self.node(m, regular), self.below(24_000)),
            29..37 => {
                let (at, len) = (self.below(20_000), 1 + self.below(9000));
                Op::Punch(self.node(m, regular), at, len)
            }
            37..44 => {
                let (at, len) = (self.below(20_000), 1 + self.below(6000));
                Op::Allocate(self.node(m, regular), at, len)
            }
            44..55 => {
                let flags = self.of(&[
                    SetXattrFlags::Default,
                    SetXattrFlags::Default,
                    SetXattrFlags::Create,
                    SetXattrFlags::Replace,
                ]);
                let ns = self.of(&[XattrNamespace::User, XattrNamespace::Ea]);
                let (name, len) = (self.of(&XATTRS), self.below(3000) as usize);
                Op::SetXattr(self.node(m, named), ns, name, len, byte, flags)
            }
            55..62 => {
                let node = self.node(m, |c| c.nlink > 0 && !c.xattrs.is_empty());
                let has = |ns: XattrNamespace, name: &str| {
                    let c = m.nodes[node].as_ref();
                    c.is_some_and(|c| c.xattrs.contains_key(&xattr_key(ns, name)))
                };
                let all: Vec<_> = [XattrNamespace::User, XattrNamespace::Ea]
                    .into_iter()
                    .flat_map(|ns| XATTRS.map(|name| (ns, name)))
                    .collect();
                let there: Vec<_> = all.iter().copied().filter(|x| has(x.0, x.1)).collect();
                let rather = !there.is_empty() && self.below(8) > 0;
                let (ns, name) = self.of(if rather { &there } else { &all });
                Op::RemoveXattr(node, ns, name)
            }
            62..66 => Op::Open(self.node(m, named_file)),
            66..84 => {
                let used = m.fresh..m.opens.len();
                let open: Vec<usize> = used.clone().filter(|i| m.opens[*i].1).collect();
                let last = |i: &usize| m.nodes[m.opens[*i].0].as_ref().unwrap().nlink == 0;
                let removed: Vec<usize> = open.iter().copied().filter(last).collect();
                match self.below(12) {
                    0 if !used.is_empty() => Op::Close(self.of(&used.collect::<Vec<_>>())),
                    1..7 if !removed.is_empty() => Op::Close(self.of(&removed)),
                    _ if !open.is_empty() => Op::Close(self.of(&open)),
                    _ if m.nodes.iter().flatten().any(named_file) => {
                        Op::Open(self.node(m, named_file))
                    }
                    _ => Op::Create(self.dir(), self.of(&NAMES)),
                }
            }
            84..91 => Op::SetAcl(self.node(m, named), self.acl()),
            91..98 => Op::DeleteAcl(self.node(m, |c| c.nlink > 0 && c.acl.is_some())),
            98..105 => Op::Switch(match m.profile {
                SemanticProfile::Mixed => SemanticProfile::Posix,
                _ => SemanticProfile::Mixed,
            }),
            105..112 => {
                let node = self.node(m, |c| named(c) && c.file_type != FileType::Directory);
                Op::Link(node, self.dir(), self.of(&NAMES))
            }
            112..119 => {
                let (sdir, sname) = self.entry(m);
                let (ddir, dname) = if self.below(3) == 0 {
                    self.entry(m)
                } else {
                    (self.dir(), self.of(&NAMES))
                };
                Op::Rename(sdir, sname, ddir, dname)
            }
            _ => {
                // Often the only name of an open file: it goes when the file is closed (PC-7).
                let open: Vec<_> = (m.names.iter())
                    .filter(|(_, n)| m.is_open(**n) && m.nodes[**n].as_ref().unwrap().nlink == 1)
                    .map(|((dir, name), _)| (*dir, NAMES.into_iter().find(|n| n == name).unwrap()))
                    .collect();
                let (dir, name) = if !open.is_empty() && self.below(2) == 0 {
                    self.of(&open)
                } else {
                    self.entry(m)
                };
                Op::Unlink(dir, name)
            }
        }
    }

    fn maintenance(&mut self) -> Option<Op> {
        Some(match self.below(100) {
            0..25 => Op::Apply,
            25..33 => Op::Checkpoint,
            33..38 => Op::Collect,
            38..43 => Op::Drain,
            43..47 => Op::Reopen,
            _ => return None,
        })
    }
}

/// One data plane behind simulated stores.
trait Plane {
    type E: MetadataEngine + 'static;
    type D: JournalDir + 'static;
    type S: DataStore + 'static;

    fn open(&self, profile: SemanticProfile) -> Result<Vfs<Self::E, Self::D, Self::S>>;
    fn collect(v: &Vfs<Self::E, Self::D, Self::S>) -> Result<()>;
    fn drain(v: &Vfs<Self::E, Self::D, Self::S>) -> Result<()>;
    fn arm(&self, call: u64);
    fn calls(&self) -> u64;
    fn fired(&self) -> bool;
    fn tick(&self, by: Duration);
    fn crash(&mut self, death: Death, rng: &mut SeededRng);
    fn rows(&self) -> &MemEngine;
}

struct Native(Stack, Option<Arc<DatasetCrypto>>);

impl Plane for Native {
    type E = super::crash::CrashEngine;
    type D = super::crash::CrashDir;
    type S = super::crash::CrashData;

    fn open(&self, profile: SemanticProfile) -> Result<TVfs> {
        self.0.open(VfsOptions {
            crypto: self.1.clone(),
            allow_device_nodes: true,
            profile,
            ..manual_options()
        })
    }

    fn collect(v: &TVfs) -> Result<()> {
        v.checkpoint()
    }

    fn drain(v: &TVfs) -> Result<()> {
        v.sync().map(drop)
    }

    fn arm(&self, call: u64) {
        self.0.cd.arm(call, None);
    }

    fn calls(&self) -> u64 {
        self.0.cd.calls()
    }

    fn fired(&self) -> bool {
        self.0.cd.fired()
    }

    fn tick(&self, by: Duration) {
        self.0.clock.advance(by);
    }

    fn crash(&mut self, death: Death, rng: &mut SeededRng) {
        self.0.crash(death != Death::Kill, rng);
    }

    fn rows(&self) -> &MemEngine {
        &self.0.engine.inner
    }
}

struct Object(ObjStack);

impl Plane for Object {
    type E = super::crash::CrashEngine;
    type D = super::crash::CrashDir;
    type S = crate::data_object::ObjectData<super::object_crash::CrashPacks>;

    fn open(&self, profile: SemanticProfile) -> Result<ObjVfs> {
        self.0.open_as(profile).map(|(v, _)| v)
    }

    fn collect(v: &ObjVfs) -> Result<()> {
        v.run_gc(&eager_gc()).map(drop)
    }

    fn drain(v: &ObjVfs) -> Result<()> {
        v.drain_remote().map(drop)
    }

    fn arm(&self, call: u64) {
        self.0.cd.arm(call, None);
    }

    fn calls(&self) -> u64 {
        self.0.cd.calls()
    }

    fn fired(&self) -> bool {
        self.0.cd.fired()
    }

    fn tick(&self, by: Duration) {
        self.0.clock.advance(by);
    }

    fn crash(&mut self, death: Death, rng: &mut SeededRng) {
        self.0.crash(death, rng);
    }

    fn rows(&self) -> &MemEngine {
        &self.0.engine.inner
    }
}

type V<P> = Vfs<<P as Plane>::E, <P as Plane>::D, <P as Plane>::S>;

/// A dataset with the ids that its files and handles got.
struct Live<P: Plane> {
    v: Option<V<P>>,
    inos: Vec<InodeId>,
    opens: Vec<OpenId>,
    profile: SemanticProfile,
}

impl<P: Plane> Live<P> {
    fn start(plane: &P, profile: SemanticProfile) -> Self {
        let v = plane.open(profile).unwrap();
        let sub = v.mkdir(&root(), InodeId::ROOT, b"sub", 0o755).unwrap().ino;
        Self {
            v: Some(v),
            inos: vec![InodeId::ROOT, sub],
            opens: Vec::new(),
            profile,
        }
    }

    fn run(&mut self, plane: &P, op: &Op) -> Result<()> {
        let r = root();
        if matches!(op, Op::Reopen) {
            // As after a kill: nobody closes the handles.
            self.v = None;
            self.v = Some(plane.open(self.profile)?);
            return Ok(());
        }
        let v = self.v.as_ref().unwrap();
        let ino = |n: &Node| self.inos[*n];
        match op {
            Op::Create(d, n) => {
                let a = v.create(&r, ino(d), n.as_bytes(), 0o644)?;
                self.inos.push(a.ino);
            }
            Op::Mknod(d, n, kind, rdev) => {
                let a = v.mknod(&r, ino(d), n.as_bytes(), *kind, 0o600, *rdev)?;
                self.inos.push(a.ino);
            }
            Op::Write(n, at, len, byte) => {
                let bytes = vec![*byte; *len];
                let w = v.write(&r, ino(n), *at, &bytes, Durability::LocalDurable)?;
                assert_eq!(w.written as usize, *len);
            }
            Op::Truncate(n, size) => {
                let set = SetAttr {
                    size: Some(*size),
                    ..SetAttr::default()
                };
                v.setattr(&r, ino(n), set)?;
            }
            Op::Punch(n, at, len) => drop(v.punch_hole(&r, ino(n), *at, *len)?),
            Op::Allocate(n, at, len) => drop(v.allocate(&r, ino(n), *at, *len)?),
            Op::SetXattr(n, ns, name, len, byte, flags) => {
                v.setxattr(&r, ino(n), *ns, name.as_bytes(), &vec![*byte; *len], *flags)?;
            }
            Op::RemoveXattr(n, ns, name) => v.removexattr(&r, ino(n), *ns, name.as_bytes())?,
            Op::Open(n) => {
                let owner = LockOwner::new(ProtocolKind::Smb, b"client".to_vec());
                let h = v.open_handle(&r, ino(n), owner, ShareAccess::READ, ShareMode::ALL)?;
                self.opens.push(h);
            }
            Op::Close(slot) => drop(v.close_handle(self.opens[*slot])?),
            Op::SetAcl(n, acl) => drop(v.setacl(&r, ino(n), acl)?),
            Op::DeleteAcl(n) => drop(v.deleteacl(&r, ino(n))?),
            Op::Switch(to) => {
                v.switch_profile(*to)?;
                self.profile = *to;
            }
            Op::Link(n, d, name) => drop(v.link(&r, ino(n), ino(d), name.as_bytes())?),
            Op::Rename(s, from, d, to) => {
                v.rename(&r, ino(s), from.as_bytes(), ino(d), to.as_bytes())?;
            }
            Op::Unlink(d, name) => drop(v.unlink(&r, ino(d), name.as_bytes())?),
            Op::Apply => drop(v.apply_pending()?),
            Op::Checkpoint => v.checkpoint()?,
            Op::Collect => P::collect(v)?,
            Op::Drain => P::drain(v)?,
            Op::Reopen => unreachable!("handled above"),
        }
        Ok(())
    }
}

/// Everything a client can see: the profile, and every name with its attributes and content.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Seen {
    profile: SemanticProfile,
    dirs: Vec<(Attr, Content)>,
    files: BTreeMap<(Node, String), (Attr, Content)>,
}

impl Seen {
    /// Every directory and file; a file with several names comes several times.
    fn all(&self) -> impl Iterator<Item = &(Attr, Content)> {
        self.dirs.iter().chain(self.files.values())
    }
}

fn read_all<P: Plane>(v: &V<P>, a: &Attr) -> Result<Content> {
    let r = root();
    let mut c = content(a.file_type, a.mode, a.rdev);
    c.nlink = a.nlink;
    if a.file_type == FileType::Regular {
        // A short answer before the end would be a hole in the middle of a file.
        c.data = v.read(&r, a.ino, 0, 1 << 20)?;
        assert_eq!(c.data.len() as u64, a.size, "{a:?}");
    }
    for ns in [XattrNamespace::User, XattrNamespace::Ea] {
        for name in v.listxattr(&r, a.ino, ns)? {
            let value = v.getxattr(&r, a.ino, ns, &name)?;
            c.xattrs.insert((ns.as_u8(), name), value);
        }
    }
    if let (acl, AclFidelity::Exact) = v.getacl(&r, a.ino)? {
        c.acl = Some(acl);
    }
    Ok(c)
}

fn see<P: Plane>(v: &V<P>, dirs: &[InodeId]) -> Result<Seen> {
    let mut seen = Seen {
        profile: v.profile(),
        dirs: Vec::new(),
        files: BTreeMap::new(),
    };
    for (n, dir) in dirs.iter().enumerate() {
        let a = v.getattr(*dir)?;
        seen.dirs.push((a, read_all::<P>(v, &a)?));
        let page = v.readdir(&root(), *dir, 0, 0, 1000)?;
        assert!(page.eof);
        for e in page.entries.iter().filter(|e| e.name != b"sub") {
            let a = v.getattr(e.ino)?;
            assert_eq!(v.lookup(&root(), *dir, &e.name)?, a);
            let name = String::from_utf8(e.name.clone()).unwrap();
            seen.files.insert((n, name), (a, read_all::<P>(v, &a)?));
        }
    }
    Ok(seen)
}

/// What is there equals the model; files without a name can be read through their handles, and
/// what is gone is gone.
fn compare<P: Plane>(live: &Live<P>, m: &Model, seen: &Seen, ctx: &str) {
    let v = live.v.as_ref().unwrap();
    assert_eq!(seen.profile, m.profile, "{ctx}");
    let got: BTreeMap<_, _> = seen.files.iter().map(|(k, (a, _))| (k, a.ino)).collect();
    let want: BTreeMap<_, _> = m.names.iter().map(|(k, n)| (k, live.inos[*n])).collect();
    assert_eq!(got, want, "{ctx}: names");
    for (name, node) in &m.names {
        let want = m.nodes[*node].as_ref().unwrap();
        assert_eq!(&seen.files[name].1, want, "{ctx}: {name:?}");
    }
    for (node, (_, got)) in seen.dirs.iter().enumerate() {
        assert_eq!(Some(got), m.nodes[node].as_ref(), "{ctx}: directory {node}");
    }
    for (node, want) in m.nodes.iter().enumerate().skip(2) {
        match want {
            None => assert_eq!(
                v.getattr(live.inos[node]).map_err(|e| e.kind()),
                Err(ErrorKind::Stale),
                "{ctx}: node {node} is gone"
            ),
            Some(want) if want.nlink == 0 => {
                let a = v.getattr(live.inos[node]).unwrap();
                assert_eq!(a.nlink, 0, "{ctx}: node {node}");
                let got = v.read(&root(), a.ino, 0, 1 << 20).unwrap();
                assert_eq!(got, want.data, "{ctx}: removed but open node {node}");
            }
            Some(_) => {}
        }
    }
}

/// The change counter of a file never goes back, and a file that looks different has a new one
/// (PC-60).
fn counted(before: &Seen, after: &Seen, ctx: &str) {
    let old: BTreeMap<InodeId, &(Attr, Content)> = before.all().map(|f| (f.0.ino, f)).collect();
    for (a, c) in after.all() {
        if let Some((was, had)) = old.get(&a.ino) {
            assert!(a.change >= was.change, "{ctx}: {was:?} then {a:?}");
            assert!(a.change > was.change || c == had, "{ctx}: {was:?} {a:?}");
        }
    }
}

/// No row outlives its file, and none is missing.
fn assert_rows(engine: &MemEngine, seen: &Seen, ctx: &str) {
    let files: BTreeMap<InodeId, &Content> = seen.all().map(|(a, c)| (a.ino, c)).collect();
    let names = seen.files.len() + 1;
    assert_eq!(
        engine_counts(engine),
        (files.len(), names, names),
        "{ctx}: inodes, names and cookies"
    );
    let xattrs: usize = files.values().map(|c| c.xattrs.len()).sum();
    assert_eq!(count_prefix(engine, PREFIX_XATTR), xattrs, "{ctx}: xattrs");
    let acls = files.values().filter(|c| c.acl.is_some()).count();
    assert_eq!(count_prefix(engine, PREFIX_ACL), acls, "{ctx}: ACLs");
    assert_eq!(
        count_prefix(engine, PREFIX_ORPHAN),
        0,
        "{ctx}: removed files"
    );
}

type Counts = BTreeMap<&'static str, u64>;

/// An undisturbed run: the steps, what was seen before each and after the last, and how many I/O
/// calls each step made.
struct Recorded {
    first: SemanticProfile,
    steps: Vec<Op>,
    seen: Vec<Seen>,
    calls: Vec<u64>,
}

fn record<P: Plane>(
    plane: &P,
    seed: u64,
    ops: u64,
    done: &mut [Counts; 2],
    keep: bool,
) -> Recorded {
    let mut dice = Dice(SeededRng::new(seed));
    let first = dice.of(&[SemanticProfile::Posix, SemanticProfile::Mixed]);
    let mut m = Model::new(first);
    let mut live = Live::start(plane, first);
    let dirs = live.inos.clone();
    let mut out = Recorded {
        first,
        steps: Vec::new(),
        seen: vec![see::<P>(live.v.as_ref().unwrap(), &dirs).unwrap()],
        calls: Vec::new(),
    };
    for _ in 0..ops {
        let op = dice.op(&m);
        for op in [Some(op), dice.maintenance()].into_iter().flatten() {
            let ctx = format!("seed {seed} step {}: {op:?}", out.steps.len());
            let want = m.apply(&op);
            plane.tick(Duration::from_millis(10));
            let from = plane.calls();
            let got = live.run(plane, &op).map_err(|e| e.kind());
            out.calls.push(plane.calls() - from);
            assert_eq!(got, want, "{ctx}");
            *done[0].entry(op.name()).or_default() += 1;
            *done[1].entry(op.name()).or_default() += u64::from(want.is_ok());
            let seen = see::<P>(live.v.as_ref().unwrap(), &dirs)
                .unwrap_or_else(|e| panic!("{ctx}: unreadable: {e}"));
            compare(&live, &m, &seen, &ctx);
            counted(out.seen.last().unwrap(), &seen, &ctx);
            out.steps.push(op);
            if !keep {
                out.seen.clear();
            }
            out.seen.push(seen);
        }
    }
    m.restart();
    // The handles that are still open hold files without a name; closing the dataset ends them.
    drop(live.v.take());
    live.v = Some(plane.open(m.profile).unwrap());
    let v = live.v.as_ref().unwrap();
    let last = see::<P>(v, &dirs).unwrap();
    assert_eq!(
        &last,
        out.seen.last().unwrap(),
        "seed {seed}: after a restart"
    );
    compare(&live, &m, &last, &format!("seed {seed}: after a restart"));
    v.checkpoint().unwrap();
    assert_rows(plane.rows(), &last, &format!("seed {seed}"));
    live.v.take().unwrap().close().unwrap();
    out
}

fn crypto(seed: u64, encrypted: bool) -> Option<Arc<DatasetCrypto>> {
    encrypted.then(|| make_crypto(seed ^ 0x0e87))
}

fn native(seed: u64, encrypted: bool) -> Native {
    Native(Stack::new(), crypto(seed, encrypted))
}

fn object(seed: u64, encrypted: bool) -> Object {
    let mut s = ObjStack::new(seed, encrypted);
    // Without retention a replay cannot hide what the packs lost.
    s.retain_journal = seed % 4 < 2;
    Object(s)
}

#[test]
fn extended_ops_agree_with_their_model() {
    let cases = env_count("NEROFS_VFS_EXT_PROPTEST_CASES", 25);
    let ops = env_count("NEROFS_VFS_EXT_PROPTEST_OPS", 60);
    let base = env_count("NEROFS_VFS_EXT_PROPTEST_SEED", 0xe0_0000);
    for encrypted in [false, true] {
        let mut on = [
            [Counts::new(), Counts::new()],
            [Counts::new(), Counts::new()],
        ];
        for seed in base..base + cases {
            record(&native(seed, encrypted), seed, ops, &mut on[0], false);
            record(&object(seed, encrypted), seed, ops, &mut on[1], false);
        }
        for (plane, [tried, done]) in ["native", "object"].into_iter().zip(&on) {
            println!(
                "extended model, {plane}, encrypted {encrypted}: {cases} sequences of {ops} \
                 operations agree; called {tried:?}; succeeded {done:?}"
            );
            let all: u64 = KINDS.iter().filter_map(|k| tried.get(k)).sum();
            for kind in KINDS {
                // Exactly 5 % is the floor of T-P1; a small run may miss it by chance.
                let least = if all >= 100_000 { all / 20 } else { all / 40 };
                let n = tried.get(kind).copied().unwrap_or(0);
                assert!(n >= least, "{kind}: {n} of {all} operations");
                assert!(done.contains_key(kind) && done[kind] > 0, "{kind}");
            }
        }
    }
}

/// Runs the recorded steps again with one I/O call, and every one after it, failing. Returns the
/// step that was hit.
fn crash_point<P: Plane>(new: impl Fn() -> P, seed: u64, ops: u64, at: &mut Counts) {
    let run = record(&new(), seed, ops, &mut [Counts::new(), Counts::new()], true);
    let mut rng = SeededRng::new(seed ^ 0x9e37_79b9_7f4a_7c15);
    let mut dice = Dice(SeededRng::new(seed ^ 0x51ed_270b));
    let total: u64 = run.calls.iter().sum();
    let call = if dice.below(2) == 0 {
        1 + dice.below(total)
    } else {
        // Every kind of operation alike, however few calls it makes.
        let writing = |i: &usize| run.calls[*i] > 0;
        let steps: Vec<usize> = (0..run.steps.len()).filter(writing).collect();
        let kinds: BTreeSet<_> = steps.iter().map(|i| run.steps[*i].name()).collect();
        let kind = dice.of(&kinds.into_iter().collect::<Vec<_>>());
        let of_kind = |i: &usize| run.steps[*i].name() == kind;
        let step = dice.of(&steps.into_iter().filter(of_kind).collect::<Vec<_>>());
        run.calls[..step].iter().sum::<u64>() + 1 + dice.below(run.calls[step])
    };
    let death = dice.of(&[Death::Kill, Death::Power, Death::PowerReordered]);

    let mut plane = new();
    let mut live = Live::start(&plane, run.first);
    let dirs = live.inos.clone();
    plane.arm(call);
    for (i, op) in run.steps.iter().enumerate() {
        plane.tick(Duration::from_millis(10));
        let got = live.run(&plane, op);
        if !plane.fired() {
            continue;
        }
        let ctx = format!("seed {seed} call {call} of {total} {death:?} {op:?}");
        drop(live.v.take());
        plane.crash(death, &mut rng);
        let (before, after) = (&run.seen[i], &run.seen[i + 1]);
        // The configuration names the profile; a crash inside the switch leaves either.
        let v = match plane.open(after.profile) {
            Err(e) if e.kind() == ErrorKind::InvalidConfig => plane.open(before.profile),
            other => other,
        }
        .unwrap_or_else(|e| panic!("{ctx}: reopen: {e}"));
        let seen = see::<P>(&v, &dirs).unwrap_or_else(|e| panic!("{ctx}: unreadable: {e}"));
        assert!(
            seen == *after || (got.is_err() && seen == *before),
            "{ctx}: answered {got:?}; found neither before nor after\n\
             {seen:#?}\nbefore {before:#?}\nafter {after:#?}"
        );
        v.checkpoint()
            .unwrap_or_else(|e| panic!("{ctx}: checkpoint: {e}"));
        assert_rows(plane.rows(), &seen, &ctx);
        // The server goes on with its own work, and what a client sees stays.
        P::collect(&v).unwrap_or_else(|e| panic!("{ctx}: collection: {e}"));
        P::drain(&v).unwrap_or_else(|e| panic!("{ctx}: drain: {e}"));
        drop(v);
        plane.crash(Death::Power, &mut rng);
        let v = plane.open(seen.profile).unwrap();
        assert_eq!(see::<P>(&v, &dirs).unwrap(), seen, "{ctx}: later");
        *at.entry(op.name()).or_default() += 1;
        return;
    }
    panic!("seed {seed}: call {call} of {total} was never made");
}

#[test]
fn extended_ops_crash_sweep() {
    let points = env_count("NEROFS_VFS_EXT_CRASH_POINTS", 40);
    let ops = env_count("NEROFS_VFS_EXT_CRASH_OPS", 30);
    let base = env_count("NEROFS_VFS_EXT_CRASH_SEED", 0xe1_0000);
    let floor = env_count("NEROFS_VFS_EXT_CRASH_MIN_PER_KIND", 0);
    let mut on = [Counts::new(), Counts::new()];
    for seed in base..base + points {
        for encrypted in [false, true] {
            crash_point(|| native(seed, encrypted), seed, ops, &mut on[0]);
            crash_point(|| object(seed, encrypted), seed, ops, &mut on[1]);
        }
    }
    for (plane, at) in ["native", "object"].into_iter().zip(&on) {
        println!(
            "extended crash sweep, {plane}: {} crashes, inside {at:?}",
            at.values().sum::<u64>()
        );
        // Opening a file writes nothing, so no crash can land inside it.
        for kind in KINDS.iter().filter(|k| **k != "open") {
            let n = at.get(kind).copied().unwrap_or(0);
            assert!(n >= floor, "{kind}: {n} crashes inside");
        }
    }
}
