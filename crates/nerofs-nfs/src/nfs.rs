// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Mohamed-DN and NeroFS contributors
// Additional permission under AGPL-3.0 section 7: NeroFS Plugin Exception 1.0 (LICENSE-EXCEPTION.md)

//! The NFS program (100003), version 3: procedures 0 to 21 of RFC 1813 (WP-MB2: R-MB2-11,
//! R-MB2-12, R-MB2-17, R-MB2-20, R-MB2-27, R-MB2-30 to R-MB2-33).
//!
//! Every call except NULL starts with a file handle. The handle goes through
//! [`ExportTable::decode_handle`] (MAC, export, zone, dataset), then through the dataset's
//! generation check, before any VFS operation runs (R-MB2-33). A call whose handle verifies
//! authenticates the connection (R-MB2-27). The identity of the call is the credential after the
//! export's squash policy (R-MB2-8).
//!
//! VFS calls block, so each procedure does its VFS work in one closure on the blocking gate (with
//! the connection's share, R-MB2-26 L-5): the attributes before the operation, the operation and
//! the attributes after it are read together, which is what weak cache consistency needs.
//!
//! Non-idempotent procedures go through the duplicate request cache ([`crate::drc`]).
//!
//! Durability (MB-2 acceptance): `UNSTABLE` writes are `volatile`; `DATA_SYNC` and `FILE_SYNC`
//! are `local-durable` and answered `FILE_SYNC`; `COMMIT` calls `sync`; namespace procedures are
//! `local-durable` in the VFS. The write verifier is [`crate::nfs3::write_verifier`].
//!
//! Refused on purpose: `MKNOD` (`NFS3ERR_NOTSUPP`; no device, socket or FIFO files).

use std::sync::Arc;

use nerofs_core::durability::Durability;
use nerofs_core::id::InodeId;
use nerofs_core::principal::{AccessFlags, AccessMask, Principal};
use nerofs_core::{Error, ErrorKind, Result};
use nerofs_vfs::{Attr, FileType, SetAttr};

use crate::audit::LogLimiter;
use crate::drc::{Begin, Drc, Key};
use crate::export::{
    BlockingGate, CREATE_VERIFIER_LEN, Dataset, Export, ExportTable, HandleRejection, NodeRef,
};
use crate::nfs3::{
    DIR_PREF, FHSIZE, MAX_XFER, PATH_WIRE_MAX, Sattr, VERF_LEN, Wcc, fsid_of, put_fattr,
    put_post_op, put_post_op_fh, put_wcc, read_name, read_sattr, stat, status_of, write_verifier,
};
use crate::program::{CallCtx, ProcOutcome, Program, ProgramFuture};
use crate::rpc;
use crate::xdr::{XdrReader, XdrWriter, pad_len};

/// The NFS program number (RFC 1813).
pub const NFS_PROGRAM: u32 = 100_003;
/// The only version served.
pub const NFS_VERSION: u32 = 3;

/// Procedure numbers (RFC 1813 §3).
mod procs {
    pub(super) const NULL: u32 = 0;
    pub(super) const GETATTR: u32 = 1;
    pub(super) const SETATTR: u32 = 2;
    pub(super) const LOOKUP: u32 = 3;
    pub(super) const ACCESS: u32 = 4;
    pub(super) const READLINK: u32 = 5;
    pub(super) const READ: u32 = 6;
    pub(super) const WRITE: u32 = 7;
    pub(super) const CREATE: u32 = 8;
    pub(super) const MKDIR: u32 = 9;
    pub(super) const SYMLINK: u32 = 10;
    pub(super) const MKNOD: u32 = 11;
    pub(super) const REMOVE: u32 = 12;
    pub(super) const RMDIR: u32 = 13;
    pub(super) const RENAME: u32 = 14;
    pub(super) const LINK: u32 = 15;
    pub(super) const READDIR: u32 = 16;
    pub(super) const READDIRPLUS: u32 = 17;
    pub(super) const FSSTAT: u32 = 18;
    pub(super) const FSINFO: u32 = 19;
    pub(super) const PATHCONF: u32 = 20;
    pub(super) const COMMIT: u32 = 21;
}

/// Procedures whose replies the duplicate request cache keeps (R-MB2-12). `WRITE` and `COMMIT`
/// are re-executed: both are idempotent.
const fn is_cached(procedure: u32) -> bool {
    matches!(
        procedure,
        procs::SETATTR
            | procs::CREATE
            | procs::MKDIR
            | procs::SYMLINK
            | procs::MKNOD
            | procs::REMOVE
            | procs::RMDIR
            | procs::RENAME
            | procs::LINK
    )
}

/// Default permission bits of a file or directory whose `sattr3` has no mode.
const DEFAULT_FILE_MODE: u32 = 0o644;
const DEFAULT_DIR_MODE: u32 = 0o755;
/// Most entries asked of the VFS for one READDIR page.
const MAX_PAGE: u32 = 1024;
/// Fixed part of a READDIR/READDIRPLUS reply: status, `post_op_attr`, verifier, end of list, eof.
const DIR_REPLY_FIXED: usize = 4 + 4 + 84 + VERF_LEN + 4 + 4;
/// `FSF3_LINK | FSF3_SYMLINK | FSF3_HOMOGENEOUS | FSF3_CANSETTIME`.
const FSINFO_PROPERTIES: u32 = 0x01 | 0x02 | 0x08 | 0x10;
/// Block size reported as the read and write multiple.
const XFER_MULT: u32 = 4096;

/// Decodes arguments; a failure is `GARBAGE_ARGS`.
macro_rules! args {
    ($e:expr) => {
        match $e {
            Ok(v) => v,
            Err(_) => return ProcOutcome::GarbageArgs,
        }
    };
}

/// Runs a closure on the blocking gate with the connection's share; a failed gate is
/// `SYSTEM_ERR`.
macro_rules! blocking {
    ($self:expr, $req:expr, $f:expr) => {
        match $self.gate.run_for(&$req.ctx.conn, $f).await {
            Ok(v) => v,
            Err(_) => return ProcOutcome::SystemErr,
        }
    };
}

/// The NFS v3 program.
pub struct NfsProgram {
    exports: Arc<ExportTable>,
    gate: BlockingGate,
    drc: Arc<Drc>,
    boot: u64,
    bad_handle_log: LogLimiter,
}

impl std::fmt::Debug for NfsProgram {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("NfsProgram").finish_non_exhaustive()
    }
}

/// What every procedure after the handle check knows.
struct Req<'a> {
    ctx: &'a CallCtx,
    export: &'a Export,
    ds: Arc<dyn Dataset>,
    node: NodeRef,
    who: Principal,
    fsid: u64,
}

fn done(w: XdrWriter) -> ProcOutcome {
    w.finish()
        .map_or(ProcOutcome::SystemErr, ProcOutcome::Results)
}

fn status_only(code: u32) -> ProcOutcome {
    let mut w = XdrWriter::new();
    w.u32(code);
    done(w)
}

/// The failure body of procedure `procedure` when nothing but the status is known.
fn fail_body(procedure: u32, code: u32) -> ProcOutcome {
    let mut w = XdrWriter::new();
    w.u32(code);
    match procedure {
        procs::GETATTR => {}
        procs::SETATTR
        | procs::WRITE
        | procs::CREATE
        | procs::MKDIR
        | procs::SYMLINK
        | procs::MKNOD
        | procs::REMOVE
        | procs::RMDIR
        | procs::COMMIT => {
            w.bool(false).bool(false);
        }
        procs::RENAME => {
            w.bool(false).bool(false).bool(false).bool(false);
        }
        procs::LINK => {
            w.bool(false).bool(false).bool(false);
        }
        _ => {
            w.bool(false);
        }
    }
    done(w)
}

/// The attributes of the node a handle names, `STALE` when the inode is gone or has another
/// generation (a handle outlives neither).
fn node_attr(ds: &dyn Dataset, node: NodeRef) -> Result<Attr> {
    let a = ds.getattr(node.ino)?;
    if a.generation != node.generation {
        return Err(Error::new(
            ErrorKind::Stale,
            "the inode has another generation",
        ));
    }
    Ok(a)
}

fn st(e: &Error) -> u32 {
    status_of(e.kind())
}

/// Runs `f` between two reads of the attributes of `node` (the WCC of RFC 1813 §2.6).
fn with_wcc<T>(
    ds: &dyn Dataset,
    node: NodeRef,
    f: impl FnOnce(&Attr) -> std::result::Result<T, u32>,
) -> (Wcc, std::result::Result<T, u32>) {
    let pre = match node_attr(ds, node) {
        Ok(a) => a,
        Err(e) => return (Wcc::default(), Err(st(&e))),
    };
    let out = f(&pre);
    let post = ds.getattr(node.ino).ok();
    (
        Wcc {
            pre: Some(pre),
            post,
        },
        out,
    )
}

/// The root of an export, found by walking its path from the dataset root.
fn export_root(ds: &dyn Dataset, components: &[String]) -> Result<NodeRef> {
    ds.resolve(components).map(|r| r.node)
}

impl NfsProgram {
    /// The program: `exports` decode and authorise handles, `gate` runs VFS calls, `boot_nonce`
    /// is random per process start and goes into the write verifier.
    #[must_use]
    pub fn new(exports: Arc<ExportTable>, gate: BlockingGate, boot_nonce: u64) -> Self {
        Self {
            exports,
            gate,
            drc: Arc::new(Drc::new()),
            boot: boot_nonce,
            bad_handle_log: LogLimiter::new(),
        }
    }

    /// The duplicate request cache (tests look at its size).
    #[must_use]
    pub fn drc(&self) -> &Arc<Drc> {
        &self.drc
    }

    async fn dispatch(&self, ctx: &CallCtx, procedure: u32, args: &[u8]) -> ProcOutcome {
        if procedure == procs::NULL {
            return match XdrReader::new(args).finish() {
                Ok(()) => ProcOutcome::Results(Vec::new()),
                Err(_) => ProcOutcome::GarbageArgs,
            };
        }
        if procedure > procs::COMMIT {
            return ProcOutcome::ProcUnavail;
        }
        let mut r = XdrReader::new(args);
        let fh = args!(r.opaque(FHSIZE));
        let (handle, export) = match self.exports.decode_handle(&ctx.conn, fh) {
            Ok(v) => v,
            Err(HandleRejection::Bad(why)) => {
                if let Some(suppressed_before) = self.bad_handle_log.allow() {
                    tracing::warn!(
                        target: "audit",
                        event = "handle",
                        listener = %ctx.conn.listener,
                        peer = %ctx.conn.peer_ip(),
                        zone = %ctx.conn.zone,
                        decision = "deny",
                        reason = ?why,
                        suppressed_before,
                        "bad file handle"
                    );
                }
                return fail_body(procedure, stat::BADHANDLE);
            }
            Err(HandleRejection::Stale(_)) => return fail_body(procedure, stat::STALE),
        };
        // A handle only this server could have issued: the peer is a real client (R-MB2-27).
        ctx.conn.authenticate();
        let squashed = rpc::Principal::squash(&ctx.credential, &export.policy);
        let Ok(who) = Principal::new(squashed.uid, squashed.gid, &squashed.gids) else {
            return ProcOutcome::SystemErr;
        };
        let ticket = if is_cached(procedure) {
            let key = Key {
                client: ctx.conn.peer_ip(),
                xid: ctx.xid,
                program: NFS_PROGRAM,
                version: ctx.version,
                procedure,
                args: self.drc.hash_args(args),
                uid: who.uid(),
                gid: who.gid(),
            };
            match self.drc.begin(key) {
                Begin::Duplicate(reply) => return ProcOutcome::Results(reply.to_vec()),
                Begin::InProgress => return ProcOutcome::Drop,
                Begin::Execute(t) => Some(t),
            }
        } else {
            None
        };
        let req = Req {
            ctx,
            export,
            ds: Arc::clone(&export.dataset),
            node: NodeRef {
                ino: handle.ino,
                generation: handle.generation,
            },
            who,
            fsid: fsid_of(handle.dataset),
        };
        let out = self.execute(&req, procedure, r).await;
        if let (Some(ticket), ProcOutcome::Results(reply)) = (ticket, &out) {
            ticket.finish(reply);
        }
        out
    }

    async fn execute(&self, req: &Req<'_>, procedure: u32, r: XdrReader<'_>) -> ProcOutcome {
        match procedure {
            procs::GETATTR => self.getattr(req, r).await,
            procs::SETATTR => self.setattr(req, r).await,
            procs::LOOKUP => self.lookup(req, r).await,
            procs::ACCESS => self.access(req, r).await,
            procs::READLINK => self.readlink(req, r).await,
            procs::READ => self.read(req, r).await,
            procs::WRITE => self.write(req, r).await,
            procs::CREATE => self.create(req, r).await,
            procs::MKDIR => self.mkdir(req, r).await,
            procs::SYMLINK => self.symlink(req, r).await,
            procs::MKNOD => self.mknod(req, r).await,
            procs::REMOVE => self.remove(req, r, false).await,
            procs::RMDIR => self.remove(req, r, true).await,
            procs::RENAME => self.rename(req, r).await,
            procs::LINK => self.link(req, r).await,
            procs::READDIR => self.readdir(req, r, false).await,
            procs::READDIRPLUS => self.readdir(req, r, true).await,
            procs::FSSTAT => self.fsstat(req, r).await,
            procs::FSINFO => self.fsinfo(req, r).await,
            procs::PATHCONF => self.pathconf(req, r).await,
            procs::COMMIT => self.commit(req, r).await,
            _ => ProcOutcome::ProcUnavail,
        }
    }

    /// The handle of `attr` under `req`'s export, `None` when the dataset has no keys.
    fn handle_of(&self, req: &Req<'_>, attr: &Attr) -> Option<[u8; crate::handle::HANDLE_LEN]> {
        self.exports
            .encode_handle(
                req.export,
                NodeRef {
                    ino: attr.ino,
                    generation: attr.generation,
                },
            )
            .ok()
    }

    async fn getattr(&self, req: &Req<'_>, r: XdrReader<'_>) -> ProcOutcome {
        args!(r.finish());
        let (ds, node) = (Arc::clone(&req.ds), req.node);
        let out = blocking!(self, req, move || node_attr(&*ds, node));
        match out {
            Ok(a) => {
                let mut w = XdrWriter::new();
                w.u32(stat::OK);
                put_fattr(&mut w, &a, req.fsid);
                done(w)
            }
            Err(e) => status_only(st(&e)),
        }
    }

    async fn setattr(&self, req: &Req<'_>, mut r: XdrReader<'_>) -> ProcOutcome {
        let sattr = args!(read_sattr(&mut r));
        let guard = if args!(r.bool()) {
            let secs = args!(r.u32());
            let nanos = args!(r.u32());
            Some((secs, nanos))
        } else {
            None
        };
        args!(r.finish());
        let (ds, node, who) = (Arc::clone(&req.ds), req.node, req.who.clone());
        // A size change by the owner of a file the client already opened (R-MB2-30).
        let flags = if sattr.size.is_some() {
            AccessFlags::OWNER_OVERRIDE
        } else {
            AccessFlags::NONE
        };
        let (wcc, out) = blocking!(self, req, move || {
            with_wcc(&*ds, node, |pre| {
                if let Some((secs, nanos)) = guard {
                    let c = pre.ctime;
                    let same = u32::try_from(c.secs().clamp(0, i64::from(u32::MAX)))
                        .is_ok_and(|s| s == secs)
                        && c.subsec_nanos() == nanos;
                    if !same {
                        return Err(stat::NOT_SYNC);
                    }
                }
                ds.setattr(&who, node.ino, sattr.to_set_attr(), flags)
                    .map(|_| ())
                    .map_err(|e| st(&e))
            })
        });
        let mut w = XdrWriter::new();
        w.u32(out.err().unwrap_or(stat::OK));
        put_wcc(&mut w, &wcc, req.fsid);
        done(w)
    }

    async fn lookup(&self, req: &Req<'_>, mut r: XdrReader<'_>) -> ProcOutcome {
        let name = args!(read_name(&mut r)).to_vec();
        args!(r.finish());
        let (ds, node, who) = (Arc::clone(&req.ds), req.node, req.who.clone());
        let components = req.export.components.clone();
        let (dir, out) = blocking!(self, req, move || {
            let dir = match node_attr(&*ds, node) {
                Ok(a) => a,
                Err(e) => return (None, Err(st(&e))),
            };
            // `..` at the root of the export is the root itself (R-MB2-33): the client never
            // learns, and never gets a handle for, what lies above the export.
            if name == b".." {
                match export_root(&*ds, &components) {
                    Ok(root) if root.ino == dir.ino => return (Some(dir), Ok(dir)),
                    Ok(_) => {}
                    Err(e) => return (Some(dir), Err(st(&e))),
                }
            }
            let out = ds.lookup(&who, dir.ino, &name).map_err(|e| st(&e));
            (Some(dir), out)
        });
        let mut w = XdrWriter::new();
        match out {
            Ok(child) => {
                let Some(fh) = self.handle_of(req, &child) else {
                    return ProcOutcome::SystemErr;
                };
                w.u32(stat::OK).opaque(&fh);
                put_post_op(&mut w, Some(&child), req.fsid);
                put_post_op(&mut w, dir.as_ref(), req.fsid);
            }
            Err(code) => {
                w.u32(code);
                put_post_op(&mut w, dir.as_ref(), req.fsid);
            }
        }
        done(w)
    }

    async fn access(&self, req: &Req<'_>, mut r: XdrReader<'_>) -> ProcOutcome {
        let wanted = args!(r.u32());
        args!(r.finish());
        let (ds, node, who) = (Arc::clone(&req.ds), req.node, req.who.clone());
        let requested = AccessMask::from_bits(wanted);
        let (attr, out) = blocking!(self, req, move || {
            match node_attr(&*ds, node) {
                // ACCESS never uses the owner override: a client must not open a read-only file
                // for writing because ACCESS said yes (R1-M1, R-MB2-30).
                Ok(a) => (
                    Some(a),
                    ds.access(&who, node.ino, requested).map_err(|e| st(&e)),
                ),
                Err(e) => (None, Err(st(&e))),
            }
        });
        let mut w = XdrWriter::new();
        match out {
            Ok(granted) => {
                w.u32(stat::OK);
                put_post_op(&mut w, attr.as_ref(), req.fsid);
                w.u32(granted.bits() & wanted);
            }
            Err(code) => {
                w.u32(code);
                put_post_op(&mut w, attr.as_ref(), req.fsid);
            }
        }
        done(w)
    }

    async fn readlink(&self, req: &Req<'_>, r: XdrReader<'_>) -> ProcOutcome {
        args!(r.finish());
        let (ds, node) = (Arc::clone(&req.ds), req.node);
        let (attr, out) = blocking!(self, req, move || {
            match node_attr(&*ds, node) {
                Ok(a) => (Some(a), ds.readlink(node.ino).map_err(|e| st(&e))),
                Err(e) => (None, Err(st(&e))),
            }
        });
        let mut w = XdrWriter::new();
        match out {
            Ok(target) => {
                w.u32(stat::OK);
                put_post_op(&mut w, attr.as_ref(), req.fsid);
                w.string(&target);
            }
            Err(code) => {
                w.u32(code);
                put_post_op(&mut w, attr.as_ref(), req.fsid);
            }
        }
        done(w)
    }

    async fn read(&self, req: &Req<'_>, mut r: XdrReader<'_>) -> ProcOutcome {
        let offset = args!(r.u64());
        let count = args!(r.u32()).min(MAX_XFER);
        args!(r.finish());
        let (ds, node, who) = (Arc::clone(&req.ds), req.node, req.who.clone());
        let (attr, out) = blocking!(self, req, move || {
            let pre = match node_attr(&*ds, node) {
                Ok(a) => a,
                Err(e) => return (None, Err(st(&e))),
            };
            // READ does not use the owner override: knfsd's override on READ serves a descriptor
            // opened before a chmod, which the stateless handle here cannot express (R1-N5).
            match ds.read(&who, node.ino, offset, count) {
                Ok(data) => {
                    let post = ds.getattr(node.ino).unwrap_or(pre);
                    (Some(post), Ok(data))
                }
                Err(e) => (Some(pre), Err(st(&e))),
            }
        });
        let mut w = XdrWriter::new();
        match out {
            Ok(data) => {
                let end = offset.saturating_add(data.len() as u64);
                let eof = attr.as_ref().is_none_or(|a| end >= a.size);
                w.u32(stat::OK);
                put_post_op(&mut w, attr.as_ref(), req.fsid);
                w.u32(u32::try_from(data.len()).unwrap_or(0)).bool(eof);
                w.opaque(&data);
            }
            Err(code) => {
                w.u32(code);
                put_post_op(&mut w, attr.as_ref(), req.fsid);
            }
        }
        done(w)
    }

    async fn write(&self, req: &Req<'_>, mut r: XdrReader<'_>) -> ProcOutcome {
        let offset = args!(r.u64());
        let count = args!(r.u32());
        let stable = args!(r.u32());
        let data = args!(r.opaque(MAX_XFER as usize)).to_vec();
        args!(r.finish());
        if usize::try_from(count).ok() != Some(data.len()) || stable > 2 {
            return ProcOutcome::GarbageArgs;
        }
        let class = if stable == 0 {
            Durability::Volatile
        } else {
            Durability::LocalDurable
        };
        let (ds, node, who, boot) = (Arc::clone(&req.ds), req.node, req.who.clone(), self.boot);
        let (wcc, out) = blocking!(self, req, move || {
            with_wcc(&*ds, node, |_| {
                // The owner of a file the client opened may write it whatever the mode says
                // (R-MB2-30); the handle, not the mode, is the client's proof that it opened it.
                let reply = ds
                    .write(
                        &who,
                        node.ino,
                        offset,
                        &data,
                        class,
                        AccessFlags::OWNER_OVERRIDE,
                    )
                    .map_err(|e| st(&e))?;
                // The epoch is read after the write: a failure during it changes the verifier.
                Ok((reply, write_verifier(boot, ds.epoch())))
            })
        });
        let mut w = XdrWriter::new();
        match out {
            Ok((reply, verifier)) => {
                let committed = if reply.durability == Durability::Volatile {
                    0
                } else {
                    2
                };
                w.u32(stat::OK);
                put_wcc(&mut w, &wcc, req.fsid);
                w.u32(reply.written).u32(committed);
                w.fixed_opaque(&verifier.to_be_bytes());
            }
            Err(code) => {
                w.u32(code);
                put_wcc(&mut w, &wcc, req.fsid);
            }
        }
        done(w)
    }

    /// The reply of CREATE, MKDIR and SYMLINK.
    fn created(
        &self,
        req: &Req<'_>,
        wcc: &Wcc,
        out: std::result::Result<Attr, u32>,
    ) -> ProcOutcome {
        let mut w = XdrWriter::new();
        match out {
            Ok(attr) => {
                let Some(fh) = self.handle_of(req, &attr) else {
                    return ProcOutcome::SystemErr;
                };
                w.u32(stat::OK);
                put_post_op_fh(&mut w, Some(&fh));
                put_post_op(&mut w, Some(&attr), req.fsid);
                put_wcc(&mut w, wcc, req.fsid);
            }
            Err(code) => {
                w.u32(code);
                put_wcc(&mut w, wcc, req.fsid);
            }
        }
        done(w)
    }

    async fn create(&self, req: &Req<'_>, mut r: XdrReader<'_>) -> ProcOutcome {
        let name = args!(read_name(&mut r)).to_vec();
        let how = args!(r.u32());
        enum How {
            Unchecked(Sattr),
            Guarded(Sattr),
            Exclusive([u8; CREATE_VERIFIER_LEN]),
        }
        let how = match how {
            0 => How::Unchecked(args!(read_sattr(&mut r))),
            1 => How::Guarded(args!(read_sattr(&mut r))),
            2 => {
                let v = args!(r.fixed_opaque(CREATE_VERIFIER_LEN));
                let mut verf = [0u8; CREATE_VERIFIER_LEN];
                for (d, s) in verf.iter_mut().zip(v.iter()) {
                    *d = *s;
                }
                How::Exclusive(verf)
            }
            _ => return ProcOutcome::GarbageArgs,
        };
        args!(r.finish());
        let (ds, node, who) = (Arc::clone(&req.ds), req.node, req.who.clone());
        let (wcc, out) = blocking!(self, req, move || {
            with_wcc(&*ds, node, |_| match how {
                How::Exclusive(verf) => ds
                    .create_exclusive(&who, node.ino, &name, DEFAULT_FILE_MODE, verf)
                    .map(|(a, _created)| a)
                    .map_err(|e| st(&e)),
                How::Guarded(s) => create_file(&*ds, &who, node.ino, &name, s, false),
                How::Unchecked(s) => create_file(&*ds, &who, node.ino, &name, s, true),
            })
        });
        self.created(req, &wcc, out)
    }

    async fn mkdir(&self, req: &Req<'_>, mut r: XdrReader<'_>) -> ProcOutcome {
        let name = args!(read_name(&mut r)).to_vec();
        let sattr = args!(read_sattr(&mut r));
        args!(r.finish());
        let (ds, node, who) = (Arc::clone(&req.ds), req.node, req.who.clone());
        let (wcc, out) = blocking!(self, req, move || {
            with_wcc(&*ds, node, |_| {
                let a = ds
                    .mkdir(
                        &who,
                        node.ino,
                        &name,
                        sattr.mode.unwrap_or(DEFAULT_DIR_MODE),
                    )
                    .map_err(|e| st(&e))?;
                Ok(apply_rest(&*ds, &who, a, sattr))
            })
        });
        self.created(req, &wcc, out)
    }

    async fn symlink(&self, req: &Req<'_>, mut r: XdrReader<'_>) -> ProcOutcome {
        let name = args!(read_name(&mut r)).to_vec();
        let sattr = args!(read_sattr(&mut r));
        let target = args!(r.string(PATH_WIRE_MAX)).to_vec();
        args!(r.finish());
        let (ds, node, who) = (Arc::clone(&req.ds), req.node, req.who.clone());
        let (wcc, out) = blocking!(self, req, move || {
            with_wcc(&*ds, node, |_| {
                let a = ds
                    .symlink(&who, node.ino, &name, &target)
                    .map_err(|e| st(&e))?;
                // Only the times and owner of a symlink are settable; the mode is always 0o777.
                Ok(apply_rest(
                    &*ds,
                    &who,
                    a,
                    Sattr {
                        mode: None,
                        size: None,
                        ..sattr
                    },
                ))
            })
        });
        self.created(req, &wcc, out)
    }

    async fn mknod(&self, req: &Req<'_>, mut r: XdrReader<'_>) -> ProcOutcome {
        let _name = args!(read_name(&mut r));
        let kind = args!(r.u32());
        // `mknoddata3`: devices carry attributes and a device number, sockets and FIFOs only
        // attributes, the other types nothing. Every form is decoded so a garbled call is
        // GARBAGE_ARGS, not NOTSUPP.
        let code = match kind {
            3 | 4 => {
                args!(read_sattr(&mut r));
                args!(r.u32());
                args!(r.u32());
                stat::NOTSUPP
            }
            6 | 7 => {
                args!(read_sattr(&mut r));
                stat::NOTSUPP
            }
            1 | 2 | 5 => stat::BADTYPE,
            _ => return ProcOutcome::GarbageArgs,
        };
        args!(r.finish());
        let (ds, node) = (Arc::clone(&req.ds), req.node);
        let (wcc, out) = blocking!(self, req, move || {
            with_wcc(&*ds, node, |_| Err::<(), u32>(code))
        });
        let mut w = XdrWriter::new();
        w.u32(out.err().unwrap_or(code));
        put_wcc(&mut w, &wcc, req.fsid);
        done(w)
    }

    async fn remove(&self, req: &Req<'_>, mut r: XdrReader<'_>, dir: bool) -> ProcOutcome {
        let name = args!(read_name(&mut r)).to_vec();
        args!(r.finish());
        let (ds, node, who) = (Arc::clone(&req.ds), req.node, req.who.clone());
        let (wcc, out) = blocking!(self, req, move || {
            with_wcc(&*ds, node, |_| {
                let res = if dir {
                    ds.rmdir(&who, node.ino, &name)
                } else {
                    ds.unlink(&who, node.ino, &name)
                };
                res.map_err(|e| st(&e))
            })
        });
        let mut w = XdrWriter::new();
        w.u32(out.err().unwrap_or(stat::OK));
        put_wcc(&mut w, &wcc, req.fsid);
        done(w)
    }

    /// Decodes a second handle of the same call; it must name the same export (R-MB2-31).
    fn second_handle(&self, req: &Req<'_>, fh: &[u8]) -> std::result::Result<NodeRef, u32> {
        let (handle, export) = match self.exports.decode_handle(&req.ctx.conn, fh) {
            Ok(v) => v,
            Err(HandleRejection::Bad(_)) => return Err(stat::BADHANDLE),
            Err(HandleRejection::Stale(_)) => return Err(stat::STALE),
        };
        // Another dataset or another export: the two names cannot be one atomic change, and an
        // export is its own namespace with its own policy. Decided before any VFS call.
        if export.id != req.export.id || handle.dataset != req.export.dataset.id() {
            return Err(stat::XDEV);
        }
        Ok(NodeRef {
            ino: handle.ino,
            generation: handle.generation,
        })
    }

    async fn rename(&self, req: &Req<'_>, mut r: XdrReader<'_>) -> ProcOutcome {
        let from_name = args!(read_name(&mut r)).to_vec();
        let to_fh = args!(r.opaque(FHSIZE));
        let to_name = args!(read_name(&mut r)).to_vec();
        args!(r.finish());
        let to = match self.second_handle(req, to_fh) {
            Ok(n) => n,
            Err(code) => return fail_body(procs::RENAME, code),
        };
        let (ds, from, who) = (Arc::clone(&req.ds), req.node, req.who.clone());
        let (w1, w2, out) = blocking!(self, req, move || {
            let pre1 = node_attr(&*ds, from);
            let pre2 = node_attr(&*ds, to);
            let (pre1, pre2) = match (pre1, pre2) {
                (Ok(a), Ok(b)) => (a, b),
                (Err(e), _) | (_, Err(e)) => {
                    return (Wcc::default(), Wcc::default(), Err(st(&e)));
                }
            };
            let out = ds
                .rename(&who, from.ino, &from_name, to.ino, &to_name)
                .map_err(|e| st(&e));
            (
                Wcc {
                    pre: Some(pre1),
                    post: ds.getattr(from.ino).ok(),
                },
                Wcc {
                    pre: Some(pre2),
                    post: ds.getattr(to.ino).ok(),
                },
                out,
            )
        });
        let mut w = XdrWriter::new();
        w.u32(out.err().unwrap_or(stat::OK));
        put_wcc(&mut w, &w1, req.fsid);
        put_wcc(&mut w, &w2, req.fsid);
        done(w)
    }

    async fn link(&self, req: &Req<'_>, mut r: XdrReader<'_>) -> ProcOutcome {
        let dir_fh = args!(r.opaque(FHSIZE));
        let name = args!(read_name(&mut r)).to_vec();
        args!(r.finish());
        let dir = match self.second_handle(req, dir_fh) {
            Ok(n) => n,
            Err(code) => return fail_body(procs::LINK, code),
        };
        let (ds, file, who) = (Arc::clone(&req.ds), req.node, req.who.clone());
        let (file_attr, wcc, out) = blocking!(self, req, move || {
            if let Err(e) = node_attr(&*ds, file) {
                return (None, Wcc::default(), Err(st(&e)));
            }
            let (wcc, out) = with_wcc(&*ds, dir, |_| {
                ds.link(&who, file.ino, dir.ino, &name)
                    .map(|_| ())
                    .map_err(|e| st(&e))
            });
            (ds.getattr(file.ino).ok(), wcc, out)
        });
        let mut w = XdrWriter::new();
        w.u32(out.err().unwrap_or(stat::OK));
        put_post_op(&mut w, file_attr.as_ref(), req.fsid);
        put_wcc(&mut w, &wcc, req.fsid);
        done(w)
    }

    async fn readdir(&self, req: &Req<'_>, mut r: XdrReader<'_>, plus: bool) -> ProcOutcome {
        let cookie = args!(r.u64());
        let verf_bytes = args!(r.fixed_opaque(VERF_LEN));
        let mut verf = [0u8; VERF_LEN];
        for (d, s) in verf.iter_mut().zip(verf_bytes.iter()) {
            *d = *s;
        }
        let verifier = u64::from_be_bytes(verf);
        let (dircount, maxcount) = if plus {
            (args!(r.u32()) as usize, args!(r.u32()) as usize)
        } else {
            let c = args!(r.u32()) as usize;
            (c, c)
        };
        args!(r.finish());
        let (ds, node, who) = (Arc::clone(&req.ds), req.node, req.who.clone());
        let components = req.export.components.clone();
        let out = blocking!(self, req, move || {
            read_dir(
                &*ds,
                &who,
                node,
                &components,
                DirAsk {
                    cookie,
                    verifier,
                    dircount,
                    maxcount,
                    plus,
                },
            )
        });
        let mut w = XdrWriter::new();
        match out {
            Ok(page) => {
                w.u32(stat::OK);
                put_post_op(&mut w, Some(&page.dir), req.fsid);
                w.fixed_opaque(&page.verifier.to_be_bytes());
                for e in &page.entries {
                    w.bool(true).u64(e.ino).string(&e.name).u64(e.cookie);
                    if plus {
                        put_post_op(&mut w, e.attr.as_ref(), req.fsid);
                        let fh = e.attr.as_ref().and_then(|a| self.handle_of(req, a));
                        put_post_op_fh(&mut w, fh.as_ref().map(|f| f.as_slice()));
                    }
                }
                w.bool(false).bool(page.eof);
            }
            Err(e) => {
                let (code, dir) = *e;
                w.u32(code);
                put_post_op(&mut w, dir.as_ref(), req.fsid);
            }
        }
        done(w)
    }

    async fn fsstat(&self, req: &Req<'_>, r: XdrReader<'_>) -> ProcOutcome {
        args!(r.finish());
        let (ds, node) = (Arc::clone(&req.ds), req.node);
        let (attr, out) = blocking!(self, req, move || {
            match node_attr(&*ds, node) {
                // The space of the data store: a full journal or metadata file system is not
                // visible here (R-MB2-32, PROTOCOL_COMPATIBILITY known gap).
                Ok(a) => (Some(a), ds.statfs().map_err(|e| st(&e))),
                Err(e) => (None, Err(st(&e))),
            }
        });
        let mut w = XdrWriter::new();
        match out {
            Ok(s) => {
                w.u32(stat::OK);
                put_post_op(&mut w, attr.as_ref(), req.fsid);
                w.u64(s.total_bytes)
                    .u64(s.free_bytes)
                    .u64(s.avail_bytes)
                    .u64(s.total_files)
                    .u64(s.free_files)
                    .u64(s.avail_files)
                    .u32(0);
            }
            Err(code) => {
                w.u32(code);
                put_post_op(&mut w, attr.as_ref(), req.fsid);
            }
        }
        done(w)
    }

    async fn fsinfo(&self, req: &Req<'_>, r: XdrReader<'_>) -> ProcOutcome {
        args!(r.finish());
        let (ds, node) = (Arc::clone(&req.ds), req.node);
        let (attr, limits) = blocking!(self, req, move || {
            match node_attr(&*ds, node) {
                Ok(a) => (Some(a), Ok(ds.limits())),
                Err(e) => (None, Err(st(&e))),
            }
        });
        let mut w = XdrWriter::new();
        match limits {
            Ok(l) => {
                // T-L6: 1 MiB per transfer, never above what the VFS accepts.
                let max = MAX_XFER.min(l.max_io);
                w.u32(stat::OK);
                put_post_op(&mut w, attr.as_ref(), req.fsid);
                w.u32(max)
                    .u32(max)
                    .u32(XFER_MULT)
                    .u32(max)
                    .u32(max)
                    .u32(XFER_MULT)
                    .u32(DIR_PREF)
                    .u64(l.max_file_size);
                // time_delta: timestamps have nanosecond resolution.
                w.u32(0).u32(1);
                w.u32(FSINFO_PROPERTIES);
            }
            Err(code) => {
                w.u32(code);
                put_post_op(&mut w, attr.as_ref(), req.fsid);
            }
        }
        done(w)
    }

    async fn pathconf(&self, req: &Req<'_>, r: XdrReader<'_>) -> ProcOutcome {
        args!(r.finish());
        let (ds, node) = (Arc::clone(&req.ds), req.node);
        let (attr, out) = blocking!(self, req, move || {
            match node_attr(&*ds, node) {
                Ok(a) => (Some(a), Ok(ds.pathconf())),
                Err(e) => (None, Err(st(&e))),
            }
        });
        let mut w = XdrWriter::new();
        match out {
            Ok(p) => {
                w.u32(stat::OK);
                put_post_op(&mut w, attr.as_ref(), req.fsid);
                w.u32(p.link_max)
                    .u32(p.name_max)
                    .bool(p.no_trunc)
                    .bool(p.chown_restricted)
                    .bool(p.case_insensitive)
                    .bool(p.case_preserving);
            }
            Err(code) => {
                w.u32(code);
                put_post_op(&mut w, attr.as_ref(), req.fsid);
            }
        }
        done(w)
    }

    async fn commit(&self, req: &Req<'_>, mut r: XdrReader<'_>) -> ProcOutcome {
        let _offset = args!(r.u64());
        let _count = args!(r.u32());
        args!(r.finish());
        let (ds, node, boot) = (Arc::clone(&req.ds), req.node, self.boot);
        let (wcc, out) = blocking!(self, req, move || {
            with_wcc(&*ds, node, |_| {
                // Everything appended before this call is durable on return, whatever the range
                // (the VFS has one log): the whole dataset is synced.
                ds.sync().map_err(|e| st(&e))?;
                Ok(write_verifier(boot, ds.epoch()))
            })
        });
        let mut w = XdrWriter::new();
        match out {
            Ok(verifier) => {
                w.u32(stat::OK);
                put_wcc(&mut w, &wcc, req.fsid);
                w.fixed_opaque(&verifier.to_be_bytes());
            }
            Err(code) => {
                w.u32(code);
                put_wcc(&mut w, &wcc, req.fsid);
            }
        }
        done(w)
    }
}

impl Program for NfsProgram {
    fn number(&self) -> u32 {
        NFS_PROGRAM
    }

    fn versions(&self) -> (u32, u32) {
        (NFS_VERSION, NFS_VERSION)
    }

    fn call<'a>(&'a self, ctx: &'a CallCtx, procedure: u32, args: &'a [u8]) -> ProgramFuture<'a> {
        Box::pin(self.dispatch(ctx, procedure, args))
    }
}

/// Applies what a `sattr3` carries beyond the mode to a file or directory just created. The
/// create has happened: a refused attribute (an owner change by a caller who may not) leaves the
/// object as created and is not an error of the create (RFC 1813 §3.3.8).
fn apply_rest(ds: &dyn Dataset, who: &Principal, created: Attr, sattr: Sattr) -> Attr {
    let rest = Sattr {
        mode: None,
        ..sattr
    };
    if !rest.has_more_than_mode() {
        return created;
    }
    ds.setattr(
        who,
        created.ino,
        rest.to_set_attr(),
        AccessFlags::OWNER_OVERRIDE,
    )
    .unwrap_or(created)
}

/// CREATE with `UNCHECKED` or `GUARDED`.
fn create_file(
    ds: &dyn Dataset,
    who: &Principal,
    dir: InodeId,
    name: &[u8],
    sattr: Sattr,
    unchecked: bool,
) -> std::result::Result<Attr, u32> {
    match ds.create(who, dir, name, sattr.mode.unwrap_or(DEFAULT_FILE_MODE)) {
        Ok(a) => Ok(apply_rest(ds, who, a, sattr)),
        Err(e) if unchecked && e.kind() == ErrorKind::AlreadyExists => {
            let existing = ds.lookup(who, dir, name).map_err(|e| st(&e))?;
            if existing.file_type != FileType::Regular {
                return Err(stat::EXIST);
            }
            // An existing file is opened, truncated when the client sent a size.
            match sattr.size {
                Some(size) => ds
                    .setattr(
                        who,
                        existing.ino,
                        SetAttr {
                            size: Some(size),
                            ..SetAttr::default()
                        },
                        AccessFlags::OWNER_OVERRIDE,
                    )
                    .map_err(|e| st(&e)),
                None => Ok(existing),
            }
        }
        Err(e) => Err(st(&e)),
    }
}

/// One directory entry of a reply.
struct OutEntry {
    ino: u64,
    name: Vec<u8>,
    cookie: u64,
    attr: Option<Attr>,
}

/// A page of a directory with the attributes of the directory itself.
struct OutPage {
    dir: Attr,
    verifier: u64,
    entries: Vec<OutEntry>,
    eof: bool,
}

#[derive(Clone, Copy)]
struct DirAsk {
    cookie: u64,
    verifier: u64,
    dircount: usize,
    maxcount: usize,
    plus: bool,
}

/// Cookie of `.`; `..` is 2; the VFS numbers its entries from 3 (R-MB3-4).
const COOKIE_DOT: u64 = 1;
const COOKIE_DOTDOT: u64 = 2;

fn entry_size(plus: bool, name_len: usize, with_attr: bool) -> (usize, usize) {
    let name = 4 + name_len + pad_len(name_len);
    // entry3: follows, fileid, name, cookie. entryplus3 adds post_op_attr and post_op_fh3.
    let names = 8 + name + 8;
    let mut total = 4 + names;
    if plus {
        total += if with_attr { 4 + 84 } else { 4 };
        total += if with_attr {
            4 + 4 + crate::handle::HANDLE_LEN + pad_len(crate::handle::HANDLE_LEN)
        } else {
            4
        };
    }
    (total, names)
}

type DirError = Box<(u32, Option<Attr>)>;

fn read_dir(
    ds: &dyn Dataset,
    who: &Principal,
    node: NodeRef,
    components: &[String],
    ask: DirAsk,
) -> std::result::Result<OutPage, DirError> {
    let dir = node_attr(ds, node).map_err(|e| Box::new((st(&e), None)))?;
    let fail = |e: &Error| Box::new((st(e), Some(dir)));
    // `.` and `..` are synthesised: cookies 1 and 2, below every VFS cookie.
    let parent = if ask.cookie < COOKIE_DOTDOT {
        let root = export_root(ds, components).map_err(|e| fail(&e))?;
        if root.ino == dir.ino {
            dir
        } else {
            match dir.parent {
                Some(p) => ds.getattr(p).map_err(|e| fail(&e))?,
                None => dir,
            }
        }
    } else {
        dir
    };
    let min_entry = if ask.plus { 36 } else { 28 };
    let limit = u32::try_from(ask.maxcount.saturating_sub(DIR_REPLY_FIXED) / min_entry)
        .unwrap_or(MAX_PAGE)
        .clamp(1, MAX_PAGE);
    let vfs_cookie = if ask.cookie <= COOKIE_DOTDOT {
        0
    } else {
        ask.cookie
    };
    let page = ds
        .readdir(who, dir.ino, vfs_cookie, ask.verifier, limit)
        .map_err(|e| fail(&e))?;

    let mut entries: Vec<OutEntry> = Vec::new();
    let mut total = DIR_REPLY_FIXED;
    let mut names = 0usize;
    let mut full = false;
    let mut push = |e: OutEntry, entries: &mut Vec<OutEntry>| -> bool {
        let (size, name_bytes) = entry_size(ask.plus, e.name.len(), e.attr.is_some());
        if total.saturating_add(size) > ask.maxcount
            || (ask.plus && names.saturating_add(name_bytes) > ask.dircount)
        {
            return false;
        }
        total += size;
        names += name_bytes;
        entries.push(e);
        true
    };
    if ask.cookie == 0 {
        let e = OutEntry {
            ino: dir.ino.get(),
            name: b".".to_vec(),
            cookie: COOKIE_DOT,
            attr: ask.plus.then_some(dir),
        };
        full = !push(e, &mut entries);
    }
    if !full && ask.cookie < COOKIE_DOTDOT {
        let e = OutEntry {
            ino: parent.ino.get(),
            name: b"..".to_vec(),
            cookie: COOKIE_DOTDOT,
            attr: ask.plus.then_some(parent),
        };
        full = !push(e, &mut entries);
    }
    if !full {
        for e in page.entries {
            let attr = if ask.plus {
                ds.getattr(e.ino).ok()
            } else {
                None
            };
            let out = OutEntry {
                ino: e.ino.get(),
                name: e.name,
                cookie: e.cookie,
                attr,
            };
            if !push(out, &mut entries) {
                full = true;
                break;
            }
        }
    }
    if entries.is_empty() && full {
        // Not even one entry fits in what the client allowed.
        return Err(Box::new((stat::TOOSMALL, Some(dir))));
    }
    Ok(OutPage {
        dir,
        verifier: page.verifier,
        entries,
        eof: page.eof && !full,
    })
}
