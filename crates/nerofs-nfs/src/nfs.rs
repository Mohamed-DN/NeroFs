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
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

use nerofs_core::durability::Durability;
use nerofs_core::id::InodeId;
use nerofs_core::principal::{AccessFlags, AccessMask, Principal};
use nerofs_core::{Error, ErrorKind, Result};
use nerofs_vfs::{Attr, FileType, SetAttr};

use crate::audit::LogLimiter;
use crate::drc::{Begin, Drc, Key};
use crate::export::{
    BlockingGate, CREATE_VERIFIER_LEN, Dataset, Export, ExportTable, HandleRejection, NodeRef,
    SharedExports,
};
use crate::nfs3::{
    DIR_PREF, FHSIZE, MAX_XFER, PATH_WIRE_MAX, Sattr, Shown, VERF_LEN, Wcc, fsid_of, put_fattr,
    put_post_op, put_post_op_fh, put_wcc, read_name, read_sattr, stat, status_of, write_verifier,
};
use crate::program::{CallCtx, ProcOutcome, Program, ProgramFuture};
use crate::recorded::{Actor, Recorded};
use crate::rpc;
use crate::waiting::Held;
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

/// Procedures that a record of the dataset hears of: those that are recorded, are refused, or name files.
const fn is_recorded(procedure: u32) -> bool {
    is_cached(procedure)
        || matches!(
            procedure,
            procs::LOOKUP | procs::READ | procs::WRITE | procs::READDIR | procs::READDIRPLUS
        )
}

/// So long a reply waits for its record. Then the client gets none.
const RECORD_WAIT: Duration = Duration::from_secs(30);

fn actor_of(ctx: &CallCtx, export: &Export, who: &Principal) -> Actor {
    Actor {
        export: export.name.clone(),
        uid: who.uid(),
        gid: who.gid(),
        claimed_uid: match &ctx.credential {
            rpc::Credential::Sys(sys) if sys.uid != who.uid() => Some(sys.uid),
            _ => None,
        },
        address: ctx.conn.peer_ip(),
        caller: ctx.conn.caller().cloned(),
    }
}

/// Default permission bits of a file or directory whose `sattr3` has no mode.
const DEFAULT_FILE_MODE: u32 = 0o644;
const DEFAULT_DIR_MODE: u32 = 0o755;
/// Most entries asked of the VFS for one READDIR page.
const MAX_PAGE: u32 = 1024;
/// More than a READDIRPLUS reply can have: a page of names of 255 bytes, with attributes and handles.
const MAX_DIR_REPLY: usize = MAX_PAGE as usize * 512;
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

/// Waits for what the blocking gate gives. A dataset that is full of calls that do not end is `Busy`, a
/// failed gate is `SYSTEM_ERR`.
macro_rules! ran {
    ($run:expr) => {
        match $run.await {
            Ok(v) => v,
            Err(e) if e.kind() == ErrorKind::Unavailable => return ProcOutcome::Busy,
            Err(_) => return ProcOutcome::SystemErr,
        }
    };
}

/// Runs a closure on the blocking gate with the connection's share of the dataset. At most one per
/// procedure: `Busy` promises that nothing was done.
macro_rules! blocking {
    ($self:expr, $req:expr, $f:expr) => {{
        let runs = $req.ctx.runs.clone();
        let run = move || {
            runs.mark();
            $f()
        };
        ran!(
            $self
                .gate
                .run_for(&$req.ctx.conn, &$req.export.dataset, run)
        )
    }};
}

/// The same for a call that returns data, whose size `$size` tells. It does not run while too many
/// replies wait. The second value counts it from here on, and goes with the reply to the writer.
macro_rules! blocking_data {
    ($self:expr, $req:expr, $f:expr, $size:expr) => {{
        let replies = $req.ctx.conn.replies();
        if replies.is_some_and(|r| !r.have_room()) {
            return ProcOutcome::Later;
        }
        let call = replies.map(|r| r.data_call());
        let started = call.clone();
        let run = move || {
            // Again: many may have waited for the dataset together.
            if started.as_ref().is_some_and(|c| !c.start()) {
                return None;
            }
            let out = $f();
            let held = started.map(|c| c.end($size(&out)));
            Some((out, held))
        };
        let run = $self
            .gate
            .run_for(&$req.ctx.conn, &$req.export.dataset, run);
        let done = match call {
            Some(call) => ran!(call.watch(run)),
            None => ran!(run),
        };
        match done {
            Some(done) => done,
            None => return ProcOutcome::Later,
        }
    }};
}

/// The NFS v3 program.
pub struct NfsProgram {
    exports: Arc<SharedExports>,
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
    /// The table of this call. Everything the call does goes by it.
    exports: &'a ExportTable,
    export: &'a Export,
    /// The dataset of the export, or what records the calls on it.
    ds: Arc<dyn Dataset>,
    node: NodeRef,
    who: Principal,
    shown: Shown,
}

fn done(w: XdrWriter) -> ProcOutcome {
    w.finish()
        .map_or(ProcOutcome::SystemErr, ProcOutcome::Results)
}

/// As [`done`], for a call that returned data.
fn done_with_data(w: XdrWriter, held: Option<Held>) -> ProcOutcome {
    match (done(w), held) {
        (ProcOutcome::Results(results), Some(held)) => ProcOutcome::Data(results, held),
        (out, _) => out,
    }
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

/// Runs `f` on `node` after confirming the handle's generation (`STALE` otherwise) and reads
/// `post` attributes afterwards. `pre` is omitted (`None`, RFC 1813 §2.6) rather than read outside
/// the VFS mutation lock, so concurrent mutations cannot cause false cache hits (R-MB2-50, PC-60).
fn with_wcc<T>(
    ds: &dyn Dataset,
    node: NodeRef,
    f: impl FnOnce(&Attr) -> std::result::Result<T, u32>,
) -> (Wcc, std::result::Result<T, u32>) {
    let guard_attr = match node_attr(ds, node) {
        Ok(a) => a,
        Err(e) => return (Wcc::default(), Err(st(&e))),
    };
    let out = f(&guard_attr);
    let post = ds.getattr(node.ino).ok();
    (Wcc { pre: None, post }, out)
}

/// The root of an export, found by walking its path from the dataset root.
fn export_root(ds: &dyn Dataset, components: &[String]) -> Result<NodeRef> {
    ds.resolve(components).map(|r| r.node)
}

/// Most parent links followed by [`check_below_root`]; `..` of a deeper directory answers STALE.
const MAX_PARENT_WALK: usize = 4096;

/// Checks that `dir` is `root` or lies below it. A directory can leave an export while a client
/// holds its handle (a rename through another export of the same dataset); `..` from there must not
/// lead the client to directories its export does not contain.
fn check_below_root(ds: &dyn Dataset, dir: &Attr, root: NodeRef) -> Result<()> {
    // Anything but a directory has no `..`: the VFS answers for it.
    if root.ino == InodeId::ROOT || dir.file_type != FileType::Directory {
        return Ok(());
    }
    let mut at = *dir;
    for _ in 0..MAX_PARENT_WALK {
        if at.ino == root.ino {
            return Ok(());
        }
        let Some(parent) = at.parent else { break };
        at = ds.getattr(parent)?;
    }
    Err(Error::new(
        ErrorKind::Stale,
        "the directory is no longer inside the export",
    ))
}

impl NfsProgram {
    /// The program: `exports` decode and authorise handles, `gate` runs VFS calls, `boot_nonce`
    /// is random per process start and goes into the write verifier.
    #[must_use]
    pub fn new(exports: Arc<SharedExports>, gate: BlockingGate, boot_nonce: u64) -> Self {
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

    /// Records a rate-limited `audit` event for a handle that failed MAC/decode verification.
    fn audit_bad_handle(&self, ctx: &CallCtx, why: &crate::handle::HandleError) {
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
        let exports = self.exports.load();
        let (handle, export) = match exports.decode_handle(&ctx.conn, fh) {
            Ok(v) => v,
            Err(HandleRejection::Bad(why)) => {
                self.audit_bad_handle(ctx, &why);
                return fail_body(procedure, stat::BADHANDLE);
            }
            Err(HandleRejection::Stale(_)) => return fail_body(procedure, stat::STALE),
            Err(HandleRejection::Port) => return fail_body(procedure, stat::PERM),
            Err(HandleRejection::NotOpen { genuine }) => {
                if genuine {
                    ctx.conn.authenticate();
                }
                return fail_body(procedure, stat::JUKEBOX);
            }
        };
        // A handle only this server could have issued: the peer is a real client (R-MB2-27).
        ctx.conn.authenticate();
        let squashed = rpc::Principal::squash(&ctx.credential, &export.policy);
        let Ok(who) = squashed.for_vfs() else {
            return ProcOutcome::SystemErr;
        };
        let ticket = if is_cached(procedure) {
            let key = Key {
                client: ctx.conn.peer_ip(),
                xid: ctx.xid,
                program: NFS_PROGRAM,
                version: ctx.version,
                procedure,
                args: self.drc.hash_args(args, who.groups()),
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
        let audit = export.dataset.audit().filter(|_| is_recorded(procedure));
        // Asked before anything is done: with a record that cannot be written, nothing changes.
        let mut admission = None;
        if let Some(a) = &audit
            && a.strict()
            && (is_cached(procedure)
                || procedure == procs::WRITE
                || (procedure == procs::READ && a.reads()))
        {
            admission = a.admit();
            if admission.is_none() {
                return fail_body(procedure, stat::JUKEBOX);
            }
        }
        let newest = Arc::new(AtomicU64::new(0));
        let ds: Arc<dyn Dataset> = match &audit {
            Some(a) => Arc::new(Recorded::new(
                Arc::clone(&export.dataset),
                Arc::clone(a),
                actor_of(ctx, export, &who),
                Arc::clone(&newest),
            )),
            None => Arc::clone(&export.dataset),
        };
        let req = Req {
            ctx,
            exports: &exports,
            export,
            ds,
            node: NodeRef {
                ino: handle.ino,
                generation: handle.generation,
            },
            who,
            shown: Shown {
                fsid: fsid_of(handle.dataset),
                owner: export.shown_owner,
            },
        };
        let out = self.execute(&req, procedure, r).await;
        if out == ProcOutcome::Busy {
            // Not executed, so not remembered either: the ticket is dropped and the client's next
            // try, with the same transaction id or a new one, is a first try.
            return fail_body(procedure, stat::JUKEBOX);
        }
        let number = newest.load(Ordering::Acquire);
        if let (Some(audit), Some(admission)) = (audit, admission)
            && number > 0
        {
            // Of its own, so that it goes on when the connection closes: until the record is on disk, the
            // same request again must find that this one is under way.
            let (told, wait) = tokio::sync::oneshot::channel();
            let reply = match (&ticket, &out) {
                (Some(_), ProcOutcome::Results(reply)) => reply.clone(),
                _ => Vec::new(),
            };
            let durable = audit.durable(number);
            tokio::spawn(async move {
                if durable.await {
                    if let Some(ticket) = ticket {
                        ticket.finish(&reply);
                    }
                    let _ = told.send(());
                }
                drop(admission);
            });
            // Never an error: the change is made. The client asks again.
            return match tokio::time::timeout(RECORD_WAIT, wait).await {
                Ok(Ok(())) => out,
                _ => ProcOutcome::Drop,
            };
        }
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
        req.exports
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
                put_fattr(&mut w, &a, req.shown);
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
        put_wcc(&mut w, &wcc, req.shown);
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
                    Ok(root) => {
                        if let Err(e) = check_below_root(&*ds, &dir, root) {
                            return (Some(dir), Err(st(&e)));
                        }
                    }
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
                put_post_op(&mut w, Some(&child), req.shown);
                put_post_op(&mut w, dir.as_ref(), req.shown);
            }
            Err(code) => {
                w.u32(code);
                put_post_op(&mut w, dir.as_ref(), req.shown);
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
                put_post_op(&mut w, attr.as_ref(), req.shown);
                w.u32(granted.bits() & wanted);
            }
            Err(code) => {
                w.u32(code);
                put_post_op(&mut w, attr.as_ref(), req.shown);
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
                put_post_op(&mut w, attr.as_ref(), req.shown);
                w.string(&target);
            }
            Err(code) => {
                w.u32(code);
                put_post_op(&mut w, attr.as_ref(), req.shown);
            }
        }
        done(w)
    }

    async fn read(&self, req: &Req<'_>, mut r: XdrReader<'_>) -> ProcOutcome {
        let offset = args!(r.u64());
        let count = args!(r.u32()).min(MAX_XFER);
        args!(r.finish());
        let (ds, node, who) = (Arc::clone(&req.ds), req.node, req.who.clone());
        let read = move || {
            let pre = match node_attr(&*ds, node) {
                Ok(a) => a,
                Err(e) => return (None, Err(st(&e))),
            };
            // READ grants owner override and read-for-exec fallback (mode 0111), matching knfsd's
            // `nfsd_read` -> `NFSD_MAY_OWNER_OVERRIDE` and `nfsd_permission` (R-MB2-49).
            match ds.read(&who, node.ino, offset, count, AccessFlags::OWNER_OVERRIDE) {
                Ok(data) => {
                    let post = ds.getattr(node.ino).unwrap_or(pre);
                    (Some(post), Ok(data))
                }
                Err(e) => (Some(pre), Err(st(&e))),
            }
        };
        let size = |(_, data): &(_, Result<Vec<u8>, u32>)| data.as_ref().map_or(0, Vec::len);
        let ((attr, out), held) = blocking_data!(self, req, read, size);
        let mut w = XdrWriter::new();
        match out {
            Ok(data) => {
                let end = offset.saturating_add(data.len() as u64);
                let eof = attr.as_ref().is_none_or(|a| end >= a.size);
                w.u32(stat::OK);
                put_post_op(&mut w, attr.as_ref(), req.shown);
                w.u32(u32::try_from(data.len()).unwrap_or(0)).bool(eof);
                w.opaque(&data);
            }
            Err(code) => {
                w.u32(code);
                put_post_op(&mut w, attr.as_ref(), req.shown);
            }
        }
        done_with_data(w, held)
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
                // Read the epoch before the write so a failure/epoch change during or after it
                // produces a distinct verifier on any later write or COMMIT (N-5).
                let epoch = ds.epoch();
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
                Ok((reply, write_verifier(boot, epoch)))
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
                put_wcc(&mut w, &wcc, req.shown);
                w.u32(reply.written).u32(committed);
                w.fixed_opaque(&verifier.to_be_bytes());
            }
            Err(code) => {
                w.u32(code);
                put_wcc(&mut w, &wcc, req.shown);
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
                put_post_op(&mut w, Some(&attr), req.shown);
                put_wcc(&mut w, wcc, req.shown);
            }
            Err(code) => {
                w.u32(code);
                put_wcc(&mut w, wcc, req.shown);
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
        put_wcc(&mut w, &wcc, req.shown);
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
                res.map(drop).map_err(|e| st(&e))
            })
        });
        let mut w = XdrWriter::new();
        w.u32(out.err().unwrap_or(stat::OK));
        put_wcc(&mut w, &wcc, req.shown);
        done(w)
    }

    /// Decodes a second handle of the same call; it must name the same export (R-MB2-31).
    fn second_handle(&self, req: &Req<'_>, fh: &[u8]) -> std::result::Result<NodeRef, u32> {
        let (handle, export) = match req.exports.decode_handle(&req.ctx.conn, fh) {
            Ok(v) => v,
            Err(HandleRejection::Bad(why)) => {
                self.audit_bad_handle(req.ctx, &why);
                return Err(stat::BADHANDLE);
            }
            Err(HandleRejection::Stale(_)) => return Err(stat::STALE),
            Err(HandleRejection::Port) => return Err(stat::PERM),
            Err(HandleRejection::NotOpen { .. }) => return Err(stat::JUKEBOX),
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
            if let Err(e) = node_attr(&*ds, from).and_then(|_| node_attr(&*ds, to)) {
                return (Wcc::default(), Wcc::default(), Err(st(&e)));
            }
            let out = ds
                .rename(&who, from.ino, &from_name, to.ino, &to_name)
                .map(drop)
                .map_err(|e| st(&e));
            (
                Wcc {
                    pre: None,
                    post: ds.getattr(from.ino).ok(),
                },
                Wcc {
                    pre: None,
                    post: ds.getattr(to.ino).ok(),
                },
                out,
            )
        });
        let mut w = XdrWriter::new();
        w.u32(out.err().unwrap_or(stat::OK));
        put_wcc(&mut w, &w1, req.shown);
        put_wcc(&mut w, &w2, req.shown);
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
        put_post_op(&mut w, file_attr.as_ref(), req.shown);
        put_wcc(&mut w, &wcc, req.shown);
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
        let read = move || {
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
        };
        let size = move |_: &_| maxcount.min(MAX_DIR_REPLY);
        let (out, held) = blocking_data!(self, req, read, size);
        let mut w = XdrWriter::new();
        match out {
            Ok(page) => {
                w.u32(stat::OK);
                put_post_op(&mut w, Some(&page.dir), req.shown);
                w.fixed_opaque(&page.verifier.to_be_bytes());
                for e in &page.entries {
                    w.bool(true).u64(e.ino).string(&e.name).u64(e.cookie);
                    if plus {
                        put_post_op(&mut w, e.attr.as_ref(), req.shown);
                        let fh = e.attr.as_ref().and_then(|a| self.handle_of(req, a));
                        put_post_op_fh(&mut w, fh.as_ref().map(|f| f.as_slice()));
                    }
                }
                w.bool(false).bool(page.eof);
            }
            Err(e) => {
                let (code, dir) = *e;
                w.u32(code);
                put_post_op(&mut w, dir.as_ref(), req.shown);
            }
        }
        done_with_data(w, held)
    }

    async fn fsstat(&self, req: &Req<'_>, r: XdrReader<'_>) -> ProcOutcome {
        args!(r.finish());
        let (ds, node) = (Arc::clone(&req.ds), req.node);
        // Where every caller is one user, the limit of that user is the size of what they see. Elsewhere the
        // callers differ, and a client keeps one answer for all of them.
        let only = req.export.policy.all_squash.then(|| req.who.uid());
        let (attr, out) = blocking!(self, req, move || {
            match node_attr(&*ds, node) {
                // The space of the data store: a full journal or metadata file system is not
                // visible here (R-MB2-32, PROTOCOL_COMPATIBILITY known gap).
                Ok(a) => {
                    let space = only.map_or_else(|| ds.statfs(), |uid| ds.statfs_of(uid));
                    (Some(a), space.map_err(|e| st(&e)))
                }
                Err(e) => (None, Err(st(&e))),
            }
        });
        let mut w = XdrWriter::new();
        match out {
            Ok(s) => {
                w.u32(stat::OK);
                put_post_op(&mut w, attr.as_ref(), req.shown);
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
                put_post_op(&mut w, attr.as_ref(), req.shown);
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
                put_post_op(&mut w, attr.as_ref(), req.shown);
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
                put_post_op(&mut w, attr.as_ref(), req.shown);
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
                put_post_op(&mut w, attr.as_ref(), req.shown);
                w.u32(p.link_max)
                    .u32(p.name_max)
                    .bool(p.no_trunc)
                    .bool(p.chown_restricted)
                    .bool(p.case_insensitive)
                    .bool(p.case_preserving);
            }
            Err(code) => {
                w.u32(code);
                put_post_op(&mut w, attr.as_ref(), req.shown);
            }
        }
        done(w)
    }

    /// COMMIT asks for no permission on the file, on purpose. RFC 1813 lists no `ACCES` for it, and a
    /// client that wrote legally must be able to commit after the file changed owner or mode: a
    /// refusal would make it drop data it still holds. The price is that whoever has a handle can
    /// have the dataset synced, which changes no data.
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
                put_wcc(&mut w, &wcc, req.shown);
                w.fixed_opaque(&verifier.to_be_bytes());
            }
            Err(code) => {
                w.u32(code);
                put_wcc(&mut w, &wcc, req.shown);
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

/// Applies what a `sattr3` carries beyond the mode to an object just created. Because the create
/// is already committed in the VFS, a refused post-create attribute (for instance `chown` by an
/// unprivileged caller) leaves the object as created and returns its real attributes (N-2).
///
/// Only uid 0 may name an owner or a group here (R-MB2-53, as `nfsd_create_setattr` of Linux): for
/// everyone else both are ignored, so the group stays the one the directory or the caller gave, and
/// the other attributes still apply.
fn apply_rest(ds: &dyn Dataset, who: &Principal, created: Attr, sattr: Sattr) -> Attr {
    let mut rest = Sattr {
        mode: None,
        ..sattr
    };
    if !who.is_root() {
        rest.uid = None;
        rest.gid = None;
    }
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

/// How many entries to ask of the VFS: as many as fit in the reply if every name has one byte. More
/// would be read, and in an encrypted dataset opened, only to be thrown away.
fn page_rows(ask: &DirAsk, with_attr: bool) -> u32 {
    let (entry, names) = entry_size(ask.plus, 1, with_attr);
    let mut rows = ask.maxcount.saturating_sub(DIR_REPLY_FIXED) / entry;
    if ask.plus {
        rows = rows.min(ask.dircount / names);
    }
    u32::try_from(rows).unwrap_or(MAX_PAGE).clamp(1, MAX_PAGE)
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
            check_below_root(ds, &dir, root).map_err(|e| fail(&e))?;
            match dir.parent {
                Some(p) => ds.getattr(p).map_err(|e| fail(&e))?,
                None => dir,
            }
        }
    } else {
        dir
    };
    // Names need `r` on the directory; attributes and handles are a LOOKUP, which needs `x`.
    // Without it READDIRPLUS answers names only (both fields are optional, RFC 1813 §3.3.17).
    let may_lookup = ask.plus
        && ds
            .access(who, dir.ino, AccessMask::LOOKUP)
            .map_err(|e| fail(&e))?
            .contains(AccessMask::LOOKUP);
    let limit = page_rows(&ask, may_lookup);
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
            attr: may_lookup.then_some(parent),
        };
        full = !push(e, &mut entries);
    }
    if !full {
        for e in page.entries {
            let attr = if may_lookup {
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

#[cfg(test)]
pub(crate) mod tests {
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::sync::{Arc, Mutex};
    use std::time::Duration;

    use nerofs_core::audit::EventKind;
    use nerofs_core::durability::Durability;
    use nerofs_core::id::{DatasetId, Generation, InodeId};
    use nerofs_core::principal::{AccessFlags, AccessMask, Principal};
    use nerofs_core::time::Timestamp;
    use nerofs_vfs::{
        Attr, DirEntry, DirPage, FileType, Gone, Limits, Moved, PathConf, SetAttr, StatFs,
        WriteReply,
    };
    use tokio::sync::{Semaphore, watch};

    use super::{
        BlockingGate, CallCtx, DirAsk, Export, ExportTable, MAX_PAGE, NfsProgram, NodeRef,
        ProcOutcome, fail_body, page_rows, procs,
    };
    use crate::export::{CREATE_VERIFIER_LEN, ConnContext, Dataset, Resolved, SharedExports};
    use crate::handle::{FileHandle, HandleKeys, HandleRegistry, export_id};
    use crate::nfs3::stat;
    use crate::recorded::{Actor, Admission, Durable, FileAudit, FileEvent};
    use crate::rpc::SquashPolicy;
    use crate::xdr::XdrWriter;

    fn bytes(outcome: ProcOutcome) -> Vec<u8> {
        if let ProcOutcome::Results(b) = outcome {
            b
        } else {
            Vec::new()
        }
    }

    fn gone() -> Gone {
        let a = sample_attr(9, FileType::Regular, 5);
        Gone {
            ino: a.ino,
            file_type: a.file_type,
            uid: a.uid,
            btime: a.btime,
            names: a.nlink,
        }
    }

    fn sample_attr(ino: u64, file_type: FileType, size: u64) -> Attr {
        let t = |s| Timestamp::new(s, 5).unwrap_or(Timestamp::UNIX_EPOCH);
        Attr {
            ino: InodeId::new(ino).unwrap_or(InodeId::ROOT),
            file_type,
            mode: if file_type == FileType::Directory {
                0o755
            } else {
                0o644
            },
            uid: 1000,
            gid: 100,
            size,
            nlink: if file_type == FileType::Directory {
                2
            } else {
                1
            },
            generation: Generation::new(3),
            change: 1,
            parent: (file_type == FileType::Directory).then_some(InodeId::ROOT),
            atime: t(10),
            mtime: t(20),
            ctime: t(30),
            btime: t(1),
            rdev: None,
        }
    }

    fn golden_fattr(ino: u64, ftype: u32, mode: u32, nlink: u32, size: u64, fsid: u64) -> Vec<u8> {
        let mut b = Vec::with_capacity(84);
        b.extend_from_slice(&ftype.to_be_bytes());
        b.extend_from_slice(&mode.to_be_bytes());
        b.extend_from_slice(&nlink.to_be_bytes());
        b.extend_from_slice(&1000u32.to_be_bytes());
        b.extend_from_slice(&100u32.to_be_bytes());
        b.extend_from_slice(&size.to_be_bytes());
        b.extend_from_slice(&size.to_be_bytes());
        b.extend_from_slice(&[0; 8]); // rdev
        b.extend_from_slice(&fsid.to_be_bytes());
        b.extend_from_slice(&ino.to_be_bytes());
        for s in [10u32, 20, 30] {
            b.extend_from_slice(&s.to_be_bytes());
            b.extend_from_slice(&5u32.to_be_bytes());
        }
        b
    }

    pub(crate) struct StubDs(pub(crate) DatasetId, pub(crate) Option<Arc<dyn FileAudit>>);
    impl Dataset for StubDs {
        fn id(&self) -> DatasetId {
            self.0
        }
        fn resolve(&self, _: &[String]) -> nerofs_core::Result<Resolved> {
            Ok(Resolved {
                node: NodeRef {
                    ino: InodeId::ROOT,
                    generation: Generation::new(3),
                },
                is_dir: true,
            })
        }
        fn epoch(&self) -> u64 {
            0x0f
        }
        fn getattr(&self, ino: InodeId) -> nerofs_core::Result<Attr> {
            Ok(if ino == InodeId::ROOT {
                sample_attr(1, FileType::Directory, 0)
            } else {
                sample_attr(ino.get(), FileType::Regular, 5)
            })
        }
        fn lookup(&self, _: &Principal, _: InodeId, _: &[u8]) -> nerofs_core::Result<Attr> {
            Ok(sample_attr(9, FileType::Regular, 5))
        }
        fn access(
            &self,
            _: &Principal,
            _: InodeId,
            m: AccessMask,
        ) -> nerofs_core::Result<AccessMask> {
            Ok(m)
        }
        fn create(&self, _: &Principal, _: InodeId, _: &[u8], _: u32) -> nerofs_core::Result<Attr> {
            Ok(sample_attr(9, FileType::Regular, 0))
        }
        fn create_exclusive(
            &self,
            _: &Principal,
            _: InodeId,
            _: &[u8],
            _: u32,
            _: [u8; CREATE_VERIFIER_LEN],
        ) -> nerofs_core::Result<(Attr, bool)> {
            Ok((sample_attr(9, FileType::Regular, 0), true))
        }
        fn mkdir(&self, _: &Principal, _: InodeId, _: &[u8], _: u32) -> nerofs_core::Result<Attr> {
            Ok(sample_attr(9, FileType::Directory, 0))
        }
        fn symlink(
            &self,
            _: &Principal,
            _: InodeId,
            _: &[u8],
            _: &[u8],
        ) -> nerofs_core::Result<Attr> {
            Ok(sample_attr(9, FileType::Symlink, 3))
        }
        fn readlink(&self, _: InodeId) -> nerofs_core::Result<Vec<u8>> {
            Ok(b"dst".to_vec())
        }
        fn link(
            &self,
            _: &Principal,
            _: InodeId,
            _: InodeId,
            _: &[u8],
        ) -> nerofs_core::Result<Attr> {
            Ok(sample_attr(9, FileType::Regular, 5))
        }
        fn read(
            &self,
            _: &Principal,
            _: InodeId,
            _: u64,
            _: u32,
            _: AccessFlags,
        ) -> nerofs_core::Result<Vec<u8>> {
            Ok(b"hello".to_vec())
        }
        fn write(
            &self,
            _: &Principal,
            _: InodeId,
            _: u64,
            data: &[u8],
            d: Durability,
            _: AccessFlags,
        ) -> nerofs_core::Result<WriteReply> {
            Ok(WriteReply {
                written: u32::try_from(data.len()).unwrap_or(0),
                durability: d,
            })
        }
        fn setattr(
            &self,
            _: &Principal,
            ino: InodeId,
            _: SetAttr,
            _: AccessFlags,
        ) -> nerofs_core::Result<Attr> {
            self.getattr(ino)
        }
        fn unlink(&self, _: &Principal, _: InodeId, _: &[u8]) -> nerofs_core::Result<Gone> {
            Ok(gone())
        }
        fn rmdir(&self, _: &Principal, _: InodeId, _: &[u8]) -> nerofs_core::Result<Gone> {
            Ok(gone())
        }
        fn rename(
            &self,
            _: &Principal,
            _: InodeId,
            _: &[u8],
            _: InodeId,
            _: &[u8],
        ) -> nerofs_core::Result<Option<Moved>> {
            Ok(Some(Moved {
                moved: gone(),
                replaced: None,
            }))
        }
        fn readdir(
            &self,
            _: &Principal,
            _: InodeId,
            _: u64,
            _: u64,
            _: u32,
        ) -> nerofs_core::Result<DirPage> {
            Ok(DirPage {
                entries: vec![DirEntry {
                    ino: InodeId::new(9).unwrap_or(InodeId::ROOT),
                    name: b"a".to_vec(),
                    file_type: FileType::Regular,
                    cookie: 3,
                }],
                verifier: 0x0102_0304_0506_0708,
                eof: true,
            })
        }
        fn statfs(&self) -> nerofs_core::Result<StatFs> {
            Ok(StatFs {
                total_bytes: 1000,
                free_bytes: 600,
                avail_bytes: 500,
                total_files: 100,
                free_files: 80,
                avail_files: 70,
            })
        }
        fn pathconf(&self) -> PathConf {
            PathConf {
                link_max: 64,
                name_max: 255,
                symlink_max: 4096,
                no_trunc: true,
                chown_restricted: true,
                case_insensitive: false,
                case_preserving: true,
            }
        }
        fn limits(&self) -> Limits {
            Limits {
                max_io: 1 << 20,
                max_file_size: 1 << 40,
                max_readdir: 1024,
            }
        }
        fn sync(&self) -> nerofs_core::Result<()> {
            Ok(())
        }
        fn audit(&self) -> Option<Arc<dyn FileAudit>> {
            self.1.clone()
        }
    }

    /// Kind, name and user.
    type Told = (EventKind, Option<Vec<u8>>, u32);

    /// A record whose disk does what the test says.
    struct SlowRecord {
        strict: bool,
        works: AtomicBool,
        places: Arc<Semaphore>,
        /// What was recorded.
        events: Mutex<Vec<Told>>,
        /// Everything up to this number is on disk.
        disk: watch::Sender<u64>,
    }

    impl SlowRecord {
        fn new(strict: bool) -> Arc<Self> {
            Arc::new(Self {
                strict,
                works: AtomicBool::new(true),
                places: Arc::new(Semaphore::new(2)),
                events: Mutex::default(),
                disk: watch::channel(0).0,
            })
        }

        fn count(&self) -> usize {
            self.events.lock().unwrap().len()
        }
    }

    impl FileAudit for SlowRecord {
        fn reads(&self) -> bool {
            false
        }
        fn strict(&self) -> bool {
            self.strict
        }
        fn admit(&self) -> Option<Admission> {
            let place = Arc::clone(&self.places).try_acquire_owned().ok()?;
            let works = self.works.load(Ordering::SeqCst);
            works.then(|| Admission::new(place))
        }
        fn record(&self, who: &Arc<Actor>, e: &FileEvent<'_>) -> u64 {
            let mut events = self.events.lock().unwrap();
            events.push((e.kind, e.place.map(|p| p.name.to_vec()), who.uid));
            events.len() as u64
        }
        fn durable(&self, number: u64) -> Durable {
            let mut disk = self.disk.subscribe();
            Box::pin(async move { disk.wait_for(|n| *n >= number).await.is_ok() })
        }
        fn learn(&self, _: InodeId, _: &[u8], _: InodeId, _: FileType) {}
        fn learn_page(&self, _: InodeId, _: &DirPage) {}
    }

    /// A server with one recorded dataset, and the arguments of a REMOVE in it.
    struct RecordedServer {
        program: Arc<NfsProgram>,
        conn: Arc<ConnContext>,
        args: Vec<u8>,
        read: Vec<u8>,
    }

    impl RecordedServer {
        fn new(record: Arc<SlowRecord>) -> Self {
            let did = DatasetId::from_bytes([1; 16]);
            let keys = Arc::new(HandleKeys::from_single(1, &[0x22; 32]));
            let mut registry = HandleRegistry::new();
            registry.insert(did, Arc::clone(&keys));
            let export = Export::new(
                "g".to_owned(),
                Arc::new(StubDs(did, Some(record))),
                Vec::new(),
                vec!["lan".to_owned()],
                SquashPolicy {
                    root_squash: true,
                    all_squash: false,
                    anon_uid: 65534,
                    anon_gid: 65534,
                },
            );
            let exports = ExportTable::new(vec![export], Arc::new(registry)).unwrap();
            let program = NfsProgram::new(
                Arc::new(SharedExports::new(exports)),
                BlockingGate::new(4),
                1,
            );
            let conn = ConnContext::new(
                ([192, 0, 2, 10], 1000).into(),
                ([192, 0, 2, 1], 2049).into(),
                "lan".into(),
                "nfs".into(),
                || {},
            );
            let handle = |ino| {
                keys.encode(&FileHandle {
                    dataset: did,
                    export: export_id("g"),
                    ino,
                    generation: Generation::new(3),
                })
            };
            let mut args = XdrWriter::new();
            args.opaque(&handle(InodeId::ROOT)).string(b"f");
            let mut read = XdrWriter::new();
            read.opaque(&handle(InodeId::new(9).unwrap()))
                .u64(0)
                .u32(16);
            Self {
                program: Arc::new(program),
                conn: Arc::new(conn),
                args: args.finish().unwrap(),
                read: read.finish().unwrap(),
            }
        }

        fn call(&self, xid: u32, procedure: u32) -> impl Future<Output = ProcOutcome> + use<> {
            self.call_as(crate::rpc::Credential::Anonymous, xid, procedure)
        }

        fn call_as(
            &self,
            credential: crate::rpc::Credential,
            xid: u32,
            procedure: u32,
        ) -> impl Future<Output = ProcOutcome> + use<> {
            let (program, conn) = (Arc::clone(&self.program), Arc::clone(&self.conn));
            let args = if procedure == procs::READ {
                self.read.clone()
            } else {
                self.args.clone()
            };
            async move {
                let ctx = CallCtx::new(conn, credential, 3, xid);
                program.dispatch(&ctx, procedure, &args).await
            }
        }
    }

    fn status(out: ProcOutcome) -> u32 {
        bytes(out)
            .first_chunk()
            .map_or(u32::MAX, |b| u32::from_be_bytes(*b))
    }

    #[tokio::test]
    async fn a_record_that_is_not_strict_never_holds_a_reply() {
        let record = SlowRecord::new(false);
        record.works.store(false, Ordering::SeqCst);
        let server = RecordedServer::new(Arc::clone(&record));
        assert_eq!(status(server.call(1, procs::REMOVE).await), stat::OK);
        let events = record.events.lock().unwrap().clone();
        assert_eq!(events, [(EventKind::Deleted, Some(b"f".to_vec()), 65534)]);
    }

    #[tokio::test]
    async fn a_repeated_request_with_other_groups_is_a_new_one() {
        let record = SlowRecord::new(false);
        let server = RecordedServer::new(Arc::clone(&record));
        let with = |gids: &[u32]| {
            crate::rpc::Credential::Sys(crate::rpc::AuthSys {
                stamp: 0,
                machine_name_len: 0,
                uid: 1000,
                gid: 1000,
                gids: gids.to_vec(),
            })
        };
        for (gids, done) in [(&[7][..], 1), (&[7], 1), (&[8], 2), (&[], 3)] {
            let out = server.call_as(with(gids), 1, procs::REMOVE).await;
            assert_eq!(status(out), stat::OK);
            assert_eq!(record.count(), done, "{gids:?}");
        }
    }

    #[tokio::test]
    async fn a_strict_reply_waits_for_the_disk_and_a_repeated_request_does_nothing_again() {
        let record = SlowRecord::new(true);
        let server = RecordedServer::new(Arc::clone(&record));
        let first = tokio::spawn(server.call(1, procs::REMOVE));
        while record.count() == 0 {
            tokio::time::sleep(Duration::from_millis(1)).await;
        }
        // Cut off only when the reply is held for the disk: the server never cuts off a change that runs.
        while record.disk.receiver_count() == 0 {
            tokio::time::sleep(Duration::from_millis(1)).await;
        }
        // The client asks again, then its connection ends.
        assert!(matches!(
            server.call(1, procs::REMOVE).await,
            ProcOutcome::Drop
        ));
        assert!(!first.is_finished());
        first.abort();
        first.await.unwrap_err();
        assert!(matches!(
            server.call(1, procs::REMOVE).await,
            ProcOutcome::Drop
        ));
        // Another one waits too. There is no third place.
        let other = tokio::spawn(server.call(2, procs::REMOVE));
        while record.count() == 1 {
            tokio::time::sleep(Duration::from_millis(1)).await;
        }
        assert_eq!(status(server.call(3, procs::REMOVE).await), stat::JUKEBOX);
        assert_eq!(record.count(), 2, "refused before anything was done");
        // Reads are not recorded here, so they do not wait.
        assert_eq!(status(server.call(4, procs::READ).await), stat::OK);

        record.disk.send_replace(1);
        while matches!(server.call(1, procs::REMOVE).await, ProcOutcome::Drop) {
            tokio::time::sleep(Duration::from_millis(1)).await;
        }
        assert_eq!(status(server.call(1, procs::REMOVE).await), stat::OK);
        assert!(!other.is_finished());
        record.disk.send_replace(2);
        assert_eq!(status(other.await.unwrap()), stat::OK);
        assert_eq!(record.count(), 2, "the repeated request did nothing");
        // The one that was refused is free to come again.
        record.disk.send_replace(3);
        assert_eq!(status(server.call(3, procs::REMOVE).await), stat::OK);
        assert_eq!(record.count(), 3);
        assert_eq!(record.places.available_permits(), 2);
    }

    #[tokio::test]
    async fn nothing_changes_while_a_strict_record_cannot_be_written() {
        let record = SlowRecord::new(true);
        record.works.store(false, Ordering::SeqCst);
        let server = RecordedServer::new(Arc::clone(&record));
        assert_eq!(status(server.call(1, procs::REMOVE).await), stat::JUKEBOX);
        assert_eq!(record.count(), 0);
        assert_eq!(status(server.call(2, procs::READ).await), stat::OK);
        record.works.store(true, Ordering::SeqCst);
        record.disk.send_replace(1);
        assert_eq!(status(server.call(1, procs::REMOVE).await), stat::OK);
    }

    #[tokio::test]
    async fn golden_success_reply_vectors_for_all_nfs3_shapes() {
        let did = DatasetId::from_bytes([0x01; 16]);
        let fsid = 0x0101_0101_0101_0101u64;
        let keys = Arc::new(HandleKeys::from_single(1, &[0x22; 32]));
        let mut reg = HandleRegistry::new();
        reg.insert(did, Arc::clone(&keys));
        let eid = export_id("g");
        let exp = Export::new(
            "g".to_owned(),
            Arc::new(StubDs(did, None)),
            Vec::new(),
            vec!["lan".to_owned()],
            SquashPolicy {
                root_squash: true,
                all_squash: false,
                anon_uid: 65534,
                anon_gid: 65534,
            },
        );
        let Ok(exports) = ExportTable::new(vec![exp], Arc::new(reg)) else {
            return;
        };
        let boot = 0x0a0b_0c0d_0e0f_0000u64;
        let prog = NfsProgram::new(
            Arc::new(SharedExports::new(exports)),
            BlockingGate::new(4),
            boot,
        );
        let conn = Arc::new(ConnContext::new(
            "192.0.2.10:1234"
                .parse()
                .unwrap_or_else(|_| ([127, 0, 0, 1], 1).into()),
            "192.0.2.1:2049"
                .parse()
                .unwrap_or_else(|_| ([127, 0, 0, 1], 2).into()),
            "lan".into(),
            "nfs".into(),
            || {},
        ));
        let ctx = |xid| CallCtx {
            conn: Arc::clone(&conn),
            xid,
            runs: crate::program::Runs::default(),
            version: 3,
            credential: crate::rpc::Credential::Anonymous,
        };
        let root_fh = keys.encode(&FileHandle {
            dataset: did,
            export: eid,
            ino: InodeId::ROOT,
            generation: Generation::new(3),
        });
        let file_fh = keys.encode(&FileHandle {
            dataset: did,
            export: eid,
            ino: InodeId::new(9).unwrap_or(InodeId::ROOT),
            generation: Generation::new(3),
        });
        let dir_fa = golden_fattr(1, 2, 0o755, 2, 0, fsid);
        let file_fa5 = golden_fattr(9, 1, 0o644, 1, 5, fsid);
        let file_fa0 = golden_fattr(9, 1, 0o644, 1, 0, fsid);
        let one = 1u32.to_be_bytes();
        let zero = 0u32.to_be_bytes();

        // 1. CREATE (OK + post_op_fh3 + post_op_attr + wcc(pre=FALSE, post=dir)).
        let mut w = XdrWriter::new();
        w.opaque(&root_fh)
            .string(b"f")
            .u32(0)
            .bool(false)
            .bool(false)
            .bool(false)
            .bool(false)
            .u32(0)
            .u32(0);
        let got = bytes(
            prog.dispatch(&ctx(1), procs::CREATE, &w.finish().unwrap_or_default())
                .await,
        );
        let mut exp = Vec::new();
        exp.extend_from_slice(&zero); // OK
        exp.extend_from_slice(&one);
        exp.extend_from_slice(&50u32.to_be_bytes());
        exp.extend_from_slice(&file_fh);
        exp.extend_from_slice(&[0, 0]); // pad 50 -> 52
        exp.extend_from_slice(&one);
        exp.extend_from_slice(&file_fa0);
        exp.extend_from_slice(&zero); // pre = FALSE
        exp.extend_from_slice(&one);
        exp.extend_from_slice(&dir_fa);
        assert_eq!(got, exp, "CREATE golden");

        // 2. READ (OK + post_op_attr + count + eof + padded opaque).
        let mut w = XdrWriter::new();
        w.opaque(&file_fh).u64(0).u32(16);
        let got = bytes(
            prog.dispatch(&ctx(2), procs::READ, &w.finish().unwrap_or_default())
                .await,
        );
        let mut exp = Vec::new();
        exp.extend_from_slice(&zero);
        exp.extend_from_slice(&one);
        exp.extend_from_slice(&file_fa5);
        exp.extend_from_slice(&5u32.to_be_bytes()); // count
        exp.extend_from_slice(&one); // eof = true
        exp.extend_from_slice(&5u32.to_be_bytes()); // data len
        exp.extend_from_slice(b"hello\0\0\0");
        assert_eq!(got, exp, "READ golden");

        // 3. WRITE (OK + wcc + count + FILE_SYNC + writeverf).
        let mut w = XdrWriter::new();
        w.opaque(&file_fh).u64(0).u32(5).u32(2).opaque(b"hello");
        let got = bytes(
            prog.dispatch(&ctx(3), procs::WRITE, &w.finish().unwrap_or_default())
                .await,
        );
        let mut exp = Vec::new();
        exp.extend_from_slice(&zero);
        exp.extend_from_slice(&zero); // pre = FALSE
        exp.extend_from_slice(&one);
        exp.extend_from_slice(&file_fa5);
        exp.extend_from_slice(&5u32.to_be_bytes());
        exp.extend_from_slice(&2u32.to_be_bytes()); // FILE_SYNC
        exp.extend_from_slice(&(boot ^ 0x0f).to_be_bytes());
        assert_eq!(got, exp, "WRITE golden");

        // 4. RENAME (OK + fromdir wcc + todir wcc).
        let mut w = XdrWriter::new();
        w.opaque(&root_fh)
            .string(b"a")
            .opaque(&root_fh)
            .string(b"b");
        let got = bytes(
            prog.dispatch(&ctx(4), procs::RENAME, &w.finish().unwrap_or_default())
                .await,
        );
        let mut exp = Vec::new();
        exp.extend_from_slice(&zero);
        for _ in 0..2 {
            exp.extend_from_slice(&zero); // pre = FALSE
            exp.extend_from_slice(&one);
            exp.extend_from_slice(&dir_fa);
        }
        assert_eq!(got, exp, "RENAME golden");

        // 5. LINK (OK + post_op_attr + dir wcc).
        let mut w = XdrWriter::new();
        w.opaque(&file_fh).opaque(&root_fh).string(b"h");
        let got = bytes(
            prog.dispatch(&ctx(5), procs::LINK, &w.finish().unwrap_or_default())
                .await,
        );
        let mut exp = Vec::new();
        exp.extend_from_slice(&zero);
        exp.extend_from_slice(&one);
        exp.extend_from_slice(&file_fa5);
        exp.extend_from_slice(&zero); // pre = FALSE
        exp.extend_from_slice(&one);
        exp.extend_from_slice(&dir_fa);
        assert_eq!(got, exp, "LINK golden");

        // 6. FSSTAT (OK + post_op_attr + 6 u64 + invarsec).
        let mut w = XdrWriter::new();
        w.opaque(&root_fh);
        let got = bytes(
            prog.dispatch(&ctx(6), procs::FSSTAT, &w.finish().unwrap_or_default())
                .await,
        );
        let mut exp = Vec::new();
        exp.extend_from_slice(&zero);
        exp.extend_from_slice(&one);
        exp.extend_from_slice(&dir_fa);
        for v in [1000u64, 600, 500, 100, 80, 70] {
            exp.extend_from_slice(&v.to_be_bytes());
        }
        exp.extend_from_slice(&zero); // invarsec
        assert_eq!(got, exp, "FSSTAT golden");

        // 7. FSINFO (OK + post_op_attr + rtmax/rtpref/rtmult/wtmax/wtpref/wtmult/dtpref/maxfilesize/delta/props).
        let mut w = XdrWriter::new();
        w.opaque(&root_fh);
        let got = bytes(
            prog.dispatch(&ctx(7), procs::FSINFO, &w.finish().unwrap_or_default())
                .await,
        );
        let mut exp = Vec::new();
        exp.extend_from_slice(&zero);
        exp.extend_from_slice(&one);
        exp.extend_from_slice(&dir_fa);
        for v in [1u32 << 20, 1 << 20, 4096, 1 << 20, 1 << 20, 4096, 32 * 1024] {
            exp.extend_from_slice(&v.to_be_bytes());
        }
        exp.extend_from_slice(&(1u64 << 40).to_be_bytes());
        exp.extend_from_slice(&0u32.to_be_bytes());
        exp.extend_from_slice(&1u32.to_be_bytes());
        exp.extend_from_slice(&0x1bu32.to_be_bytes()); // LINK|SYMLINK|HOMOGENEOUS|CANSETTIME
        assert_eq!(got, exp, "FSINFO golden");

        // 8. PATHCONF (OK + post_op_attr + linkmax/namemax + 4 bools).
        let mut w = XdrWriter::new();
        w.opaque(&root_fh);
        let got = bytes(
            prog.dispatch(&ctx(8), procs::PATHCONF, &w.finish().unwrap_or_default())
                .await,
        );
        let mut exp = Vec::new();
        exp.extend_from_slice(&zero);
        exp.extend_from_slice(&one);
        exp.extend_from_slice(&dir_fa);
        exp.extend_from_slice(&64u32.to_be_bytes());
        exp.extend_from_slice(&255u32.to_be_bytes());
        exp.extend_from_slice(&one); // no_trunc
        exp.extend_from_slice(&one); // chown_restricted
        exp.extend_from_slice(&zero); // case_insensitive
        exp.extend_from_slice(&one); // case_preserving
        assert_eq!(got, exp, "PATHCONF golden");

        // 9. READDIR (OK + post_op_attr + verifier + "." + ".." + "a" + end + eof).
        let mut w = XdrWriter::new();
        w.opaque(&root_fh).u64(0).fixed_opaque(&[0; 8]).u32(4096);
        let got = bytes(
            prog.dispatch(&ctx(9), procs::READDIR, &w.finish().unwrap_or_default())
                .await,
        );
        let mut exp = Vec::new();
        exp.extend_from_slice(&zero);
        exp.extend_from_slice(&one);
        exp.extend_from_slice(&dir_fa);
        exp.extend_from_slice(&0x0102_0304_0506_0708u64.to_be_bytes());
        for (ino, name, cookie) in [(1u64, b".".as_slice(), 1u64), (1, b"..", 2), (9, b"a", 3)] {
            exp.extend_from_slice(&one);
            exp.extend_from_slice(&ino.to_be_bytes());
            exp.extend_from_slice(&u32::try_from(name.len()).unwrap_or(0).to_be_bytes());
            exp.extend_from_slice(name);
            let pad = (4 - (name.len() % 4)) % 4;
            exp.extend(std::iter::repeat_n(0u8, pad));
            exp.extend_from_slice(&cookie.to_be_bytes());
        }
        exp.extend_from_slice(&zero); // no more entries
        exp.extend_from_slice(&one); // eof = true
        assert_eq!(got, exp, "READDIR golden");
    }

    #[test]
    fn a_directory_page_asks_for_what_fits_and_no_more() {
        let rows = |plus, dircount, maxcount, with_attr| {
            let ask = DirAsk {
                cookie: 0,
                verifier: 0,
                dircount,
                maxcount,
                plus,
            };
            page_rows(&ask, with_attr)
        };
        // Hand computed: 108 fixed bytes; entry3 with a name of one byte has 28 bytes, entryplus3
        // 176, or 36 without attributes and handle; 24 of them count for `dircount`.
        assert_eq!(rows(false, 4096, 4096, false), (4096 - 108) / 28);
        assert_eq!(rows(true, 32768, 32768, true), (32768 - 108) / 176);
        assert_eq!(rows(true, 32768, 32768, false), (32768 - 108) / 36);
        assert_eq!(rows(true, 2400, 32768, true), 100);
        // Something is asked for even when nothing fits (the reply is TOOSMALL), and never too much.
        assert_eq!(rows(true, 0, 0, true), 1);
        assert_eq!(rows(true, usize::MAX, usize::MAX, true), MAX_PAGE);
    }

    #[test]
    fn fail_body_matches_hand_computed_rfc1813_reply_shapes() {
        let code = stat::ROFS.to_be_bytes();
        // GETATTR failure: nfsstat3 only (4 bytes).
        assert_eq!(bytes(fail_body(procs::GETATTR, stat::ROFS)), code);

        // post_op_attr-only failure (LOOKUP, READ, READDIR, READDIRPLUS, FSSTAT, FSINFO, PATHCONF):
        // nfsstat3 + FALSE (8 bytes).
        let mut post_op_fail = Vec::from(code);
        post_op_fail.extend_from_slice(&[0, 0, 0, 0]);
        for p in [
            procs::LOOKUP,
            procs::READ,
            procs::READDIR,
            procs::READDIRPLUS,
            procs::FSSTAT,
            procs::FSINFO,
            procs::PATHCONF,
        ] {
            assert_eq!(bytes(fail_body(p, stat::ROFS)), post_op_fail, "proc {p}");
        }

        // wcc_data-only failure (SETATTR, WRITE, CREATE, MKDIR, SYMLINK, MKNOD, REMOVE, RMDIR, COMMIT):
        // nfsstat3 + pre=FALSE + post=FALSE (12 bytes).
        let mut wcc_fail = Vec::from(code);
        wcc_fail.extend_from_slice(&[0, 0, 0, 0, 0, 0, 0, 0]);
        for p in [
            procs::SETATTR,
            procs::WRITE,
            procs::CREATE,
            procs::MKDIR,
            procs::SYMLINK,
            procs::MKNOD,
            procs::REMOVE,
            procs::RMDIR,
            procs::COMMIT,
        ] {
            assert_eq!(bytes(fail_body(p, stat::ROFS)), wcc_fail, "proc {p}");
        }

        // LINK failure: nfsstat3 + post_op_attr(FALSE) + wcc_data(FALSE, FALSE) (16 bytes).
        let mut link_fail = Vec::from(code);
        link_fail.extend_from_slice(&[0; 12]);
        assert_eq!(bytes(fail_body(procs::LINK, stat::ROFS)), link_fail);

        // RENAME failure: nfsstat3 + fromdir wcc(FALSE, FALSE) + todir wcc(FALSE, FALSE) (20 bytes).
        let mut rename_fail = Vec::from(code);
        rename_fail.extend_from_slice(&[0; 16]);
        assert_eq!(bytes(fail_body(procs::RENAME, stat::ROFS)), rename_fail);
    }
}
