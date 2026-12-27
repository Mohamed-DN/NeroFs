// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Mohamed-DN and NeroFS contributors
// Additional permission under AGPL-3.0 section 7: NeroFS Plugin Exception 1.0 (LICENSE-EXCEPTION.md)

//! MOUNT protocol version 3 (RFC 1813 appendix I): NULL, MNT, DUMP, UMNT, UMNTALL, EXPORT
//! (WP-MB2: R-MB2-14, R-MB2-15).
//!
//! The zone of the connection decides which exports exist for the caller: a name the zone may
//! not see answers like a name that does not exist. Nothing in the mount list authorises
//! anything; the file handle's MAC does (PC-1).

use std::sync::Arc;

use nerofs_core::ErrorKind;

use crate::audit::{LogLimiter, printable};
use crate::export::{BlockingGate, MountTable, SharedExports};
use crate::program::{CallCtx, ProcOutcome, Program, ProgramFuture};
use crate::rpc::{AUTH_SYS, Principal};
use crate::xdr::{XdrReader, XdrWriter};

/// The MOUNT program number.
pub const MOUNT_PROGRAM: u32 = 100_005;
/// The only version served.
pub const MOUNT_VERSION: u32 = 3;
/// Longest `dirpath` (`MNTPATHLEN`).
pub const MNT_PATH_LEN: usize = 1024;
/// Longest `name` (`MNTNAMLEN`).
pub const MNT_NAME_LEN: usize = 255;

/// `mountstat3` values.
pub mod stat {
    /// No error.
    pub const OK: u32 = 0;
    /// Not owner.
    pub const PERM: u32 = 1;
    /// No such file or directory.
    pub const NOENT: u32 = 2;
    /// I/O error.
    pub const IO: u32 = 5;
    /// Permission denied.
    pub const ACCES: u32 = 13;
    /// Not a directory.
    pub const NOTDIR: u32 = 20;
    /// Invalid argument.
    pub const INVAL: u32 = 22;
    /// Filename too long.
    pub const NAMETOOLONG: u32 = 63;
    /// Operation not supported.
    pub const NOTSUPP: u32 = 10004;
    /// Server fault.
    pub const SERVERFAULT: u32 = 10006;
}

/// Procedure numbers.
mod procs {
    pub(super) const NULL: u32 = 0;
    pub(super) const MNT: u32 = 1;
    pub(super) const DUMP: u32 = 2;
    pub(super) const UMNT: u32 = 3;
    pub(super) const UMNTALL: u32 = 4;
    pub(super) const EXPORT: u32 = 5;
}

/// The MOUNT v3 program.
pub struct MountProgram {
    exports: Arc<SharedExports>,
    mounts: Arc<MountTable>,
    blocking: BlockingGate,
    deny_log: LogLimiter,
    full_log: LogLimiter,
    allow_log: LogLimiter,
}

impl std::fmt::Debug for MountProgram {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("MountProgram").finish_non_exhaustive()
    }
}

/// The export name a client path asks for: `/<name>`, one trailing `/` tolerated. Nothing else
/// (no `.`, `..`, sub-directory or relative form) names an export.
#[must_use]
pub fn export_name_of(path: &[u8]) -> Option<&str> {
    let path = match path.split_last() {
        Some((b'/', rest)) if !rest.is_empty() => rest,
        _ => path,
    };
    let name = path.strip_prefix(b"/")?;
    if name.is_empty() || name.contains(&b'/') || name.contains(&0) {
        return None;
    }
    std::str::from_utf8(name).ok()
}

fn status_only(code: u32) -> ProcOutcome {
    let mut w = XdrWriter::new();
    w.u32(code);
    w.finish()
        .map_or(ProcOutcome::SystemErr, ProcOutcome::Results)
}

/// Decodes the single `dirpath` argument of MNT and UMNT.
///
/// # Errors
///
/// An XDR error for a path over [`MNT_PATH_LEN`] bytes, truncation or trailing bytes.
pub fn decode_dirpath(args: &[u8]) -> Result<&[u8], crate::xdr::XdrError> {
    let mut r = XdrReader::new(args);
    let path = r.string(MNT_PATH_LEN)?;
    r.finish()?;
    Ok(path)
}

/// Encodes a successful MNT result (RFC 1813 `mountres3_ok`): the handle and the flavour list.
#[must_use]
pub fn encode_mnt_ok(handle: &[u8], flavors: &[u32]) -> Vec<u8> {
    let mut w = XdrWriter::new();
    w.u32(stat::OK).opaque(handle);
    w.u32(u32::try_from(flavors.len()).unwrap_or(0));
    for f in flavors {
        w.u32(*f);
    }
    w.finish().unwrap_or_default()
}

/// Encodes the EXPORT result: for each name a node with an empty group list.
#[must_use]
pub fn encode_exports<'a>(names: impl Iterator<Item = &'a str>) -> Vec<u8> {
    let mut w = XdrWriter::new();
    for name in names {
        w.bool(true)
            .string(format!("/{name}").as_bytes())
            .bool(false);
    }
    w.bool(false);
    w.finish().unwrap_or_default()
}

/// Encodes the DUMP result: `(hostname, dirpath)` nodes.
#[must_use]
pub fn encode_dump<'a>(entries: impl Iterator<Item = (&'a str, &'a str)>) -> Vec<u8> {
    let mut w = XdrWriter::new();
    for (host, path) in entries {
        w.bool(true).string(host.as_bytes()).string(path.as_bytes());
    }
    w.bool(false);
    w.finish().unwrap_or_default()
}

impl MountProgram {
    /// The program over `exports`, recording mounts in `mounts`.
    #[must_use]
    pub fn new(
        exports: Arc<SharedExports>,
        mounts: Arc<MountTable>,
        blocking: BlockingGate,
    ) -> Self {
        Self {
            exports,
            mounts,
            blocking,
            deny_log: LogLimiter::new(),
            full_log: LogLimiter::new(),
            allow_log: LogLimiter::new(),
        }
    }

    fn audit_mount(
        &self,
        ctx: &CallCtx,
        requested: &[u8],
        allow: bool,
        reason: &str,
        who: Option<&Principal>,
    ) {
        // The identity after the export's policy: what the call would act as (L-3).
        let (uid, gid) = (who.map(|p| p.uid), who.map(|p| p.gid));
        if allow {
            // Limited like the denials: a peer can repeat MNT at line rate and fill the log's disk.
            let Some(suppressed_before) = self.allow_log.allow() else {
                return;
            };
            tracing::info!(
                target: "audit",
                event = "mount",
                listener = %ctx.conn.listener,
                peer = %ctx.conn.peer_ip(),
                zone = %ctx.conn.zone,
                export = %printable(requested),
                decision = "allow",
                uid,
                gid,
                suppressed_before,
                "mount"
            );
        } else if let Some(suppressed_before) = self.deny_log.allow() {
            tracing::warn!(
                target: "audit",
                event = "mount",
                listener = %ctx.conn.listener,
                peer = %ctx.conn.peer_ip(),
                zone = %ctx.conn.zone,
                export = %printable(requested),
                decision = "deny",
                uid,
                gid,
                reason,
                suppressed_before,
                "mount refused"
            );
        }
    }

    async fn mnt(&self, ctx: &CallCtx, args: &[u8]) -> ProcOutcome {
        let Ok(path) = decode_dirpath(args) else {
            return ProcOutcome::GarbageArgs;
        };
        let zone: &str = &ctx.conn.zone;
        let exports = self.exports.load();
        let Some(name) = export_name_of(path) else {
            // A path below an export may hold file names, which are not for the log.
            let end = path.iter().skip(1).position(|&b| b == b'/');
            let start = end.and_then(|n| path.get(..n + 2)).unwrap_or(path);
            self.audit_mount(ctx, start, false, "not_an_export_path", None);
            return status_only(stat::NOENT);
        };
        if exports.is_not_open(zone, name) {
            self.audit_mount(ctx, path, false, "dataset_not_open", None);
            return status_only(stat::SERVERFAULT);
        }
        let Some(export) = exports.find_visible(zone, name) else {
            // The same answer whether the export is missing or hidden from this zone.
            let reason = if exports.exists(name) {
                "zone_not_allowed"
            } else {
                "no_such_export"
            };
            self.audit_mount(ctx, path, false, reason, None);
            return status_only(stat::NOENT);
        };
        let who = Principal::squash(&ctx.credential, &export.policy);
        if !export.accepts_port(ctx.conn.peer.port()) {
            self.audit_mount(ctx, path, false, "unprivileged_source_port", Some(&who));
            return status_only(stat::ACCES);
        }
        let dataset = Arc::clone(&export.dataset);
        let components = export.components.clone();
        let resolved = self
            .blocking
            .run_for(&ctx.conn, &export.dataset, move || {
                dataset.resolve(&components)
            })
            .await;
        let node = match resolved {
            Ok(Ok(r)) if r.is_dir => r.node,
            Ok(Ok(_)) => {
                self.audit_mount(ctx, path, false, "export_root_not_a_directory", Some(&who));
                return status_only(stat::NOTDIR);
            }
            Ok(Err(e)) => {
                let (code, reason) = match e.kind() {
                    ErrorKind::NotFound | ErrorKind::Stale => (stat::NOENT, "export_root_missing"),
                    ErrorKind::NotADirectory => (stat::NOTDIR, "export_root_not_a_directory"),
                    _ => (stat::IO, "export_root_error"),
                };
                self.audit_mount(ctx, path, false, reason, Some(&who));
                return status_only(code);
            }
            Err(e) => {
                // MOUNT has no "try again later" (RFC 1813 appendix I).
                let reason = if e.kind() == ErrorKind::Unavailable {
                    "dataset_busy"
                } else {
                    "blocking_pool_failed"
                };
                self.audit_mount(ctx, path, false, reason, Some(&who));
                return status_only(stat::SERVERFAULT);
            }
        };
        let Ok(bytes) = exports.encode_handle(export, node) else {
            self.audit_mount(ctx, path, false, "dataset_has_no_handle_keys", Some(&who));
            return status_only(stat::SERVERFAULT);
        };
        if !self.mounts.add(ctx.conn.peer_ip(), name)
            && let Some(suppressed_before) = self.full_log.allow()
        {
            tracing::warn!(
                listener = %ctx.conn.listener,
                suppressed_before,
                "mount list is full; this mount is not recorded"
            );
        }
        self.audit_mount(ctx, path, true, "", Some(&who));
        // A mount that succeeded ends the pre-authentication idle timeout (R-MB2-9). Not on a connection that can do
        // nothing more: it is without the TLS that the listener wants.
        if !ctx.conn.must_use_tls() {
            ctx.conn.authenticate();
        }
        ProcOutcome::Results(encode_mnt_ok(&bytes, &[AUTH_SYS]))
    }

    fn dump(&self, ctx: &CallCtx, args: &[u8]) -> ProcOutcome {
        if XdrReader::new(args).finish().is_err() {
            return ProcOutcome::GarbageArgs;
        }
        let ip = ctx.conn.peer_ip();
        let host = ip.to_string();
        let zone: &str = &ctx.conn.zone;
        let exports = self.exports.load();
        let paths: Vec<String> = self
            .mounts
            .list_for(ip)
            .into_iter()
            // Only mounts of exports this zone can still see.
            .filter(|name| exports.find_visible(zone, name).is_some())
            .map(|name| format!("/{name}"))
            .collect();
        ProcOutcome::Results(encode_dump(
            paths.iter().map(|p| (host.as_str(), p.as_str())),
        ))
    }

    fn umnt(&self, ctx: &CallCtx, args: &[u8]) -> ProcOutcome {
        let Ok(path) = decode_dirpath(args) else {
            return ProcOutcome::GarbageArgs;
        };
        if let Some(name) = export_name_of(path) {
            self.mounts.remove(ctx.conn.peer_ip(), name);
        }
        ProcOutcome::Results(Vec::new())
    }
}

impl Program for MountProgram {
    fn number(&self) -> u32 {
        MOUNT_PROGRAM
    }

    fn versions(&self) -> (u32, u32) {
        (MOUNT_VERSION, MOUNT_VERSION)
    }

    fn call<'a>(&'a self, ctx: &'a CallCtx, procedure: u32, args: &'a [u8]) -> ProgramFuture<'a> {
        Box::pin(async move {
            match procedure {
                procs::NULL => match XdrReader::new(args).finish() {
                    Ok(()) => ProcOutcome::Results(Vec::new()),
                    Err(_) => ProcOutcome::GarbageArgs,
                },
                procs::MNT => self.mnt(ctx, args).await,
                procs::DUMP => self.dump(ctx, args),
                procs::UMNT => self.umnt(ctx, args),
                procs::UMNTALL => {
                    if XdrReader::new(args).finish().is_err() {
                        return ProcOutcome::GarbageArgs;
                    }
                    self.mounts.remove_all(ctx.conn.peer_ip());
                    ProcOutcome::Results(Vec::new())
                }
                procs::EXPORT => {
                    if XdrReader::new(args).finish().is_err() {
                        return ProcOutcome::GarbageArgs;
                    }
                    let zone: &str = &ctx.conn.zone;
                    ProcOutcome::Results(encode_exports(
                        self.exports.load().visible_names(zone).into_iter(),
                    ))
                }
                _ => ProcOutcome::ProcUnavail,
            }
        })
    }
}

#[cfg(test)]
mod tests {
    use super::{decode_dirpath, encode_dump, encode_exports, encode_mnt_ok, export_name_of};
    use crate::xdr::XdrWriter;

    #[test]
    fn export_paths() {
        assert_eq!(export_name_of(b"/proj"), Some("proj"));
        assert_eq!(export_name_of(b"/proj/"), Some("proj"));
        for bad in [
            &b""[..],
            b"/",
            b"//",
            b"proj",
            b"/proj//",
            b"/proj/sub",
            b"/./proj",
            b"/../proj",
            b"//proj",
            b"/pro\xffj",
            b"/\0",
            b"/a\0b/",
        ] {
            assert_eq!(export_name_of(bad), None, "{bad:?}");
        }
    }

    #[test]
    fn golden_dirpath_argument() {
        let mut w = XdrWriter::new();
        w.string(b"/proj");
        let bytes = w.finish().unwrap();
        assert_eq!(bytes, [0, 0, 0, 5, b'/', b'p', b'r', b'o', b'j', 0, 0, 0]);
        assert_eq!(decode_dirpath(&bytes).unwrap(), b"/proj");
        // Too long, trailing byte, truncated.
        let mut w = XdrWriter::new();
        w.string(&[b'a'; 1025]);
        assert!(decode_dirpath(&w.finish().unwrap()).is_err());
        let mut long = bytes.clone();
        long.extend([0, 0, 0, 0]);
        assert!(decode_dirpath(&long).is_err());
        assert!(decode_dirpath(&bytes[..8]).is_err());
    }

    #[test]
    fn golden_mnt_ok_result() {
        let fh = [0xabu8; 6];
        assert_eq!(
            encode_mnt_ok(&fh, &[1]),
            [
                0, 0, 0, 0, // MNT3_OK
                0, 0, 0, 6, 0xab, 0xab, 0xab, 0xab, 0xab, 0xab, 0, 0, // fhandle3
                0, 0, 0, 1, 0, 0, 0, 1, // auth_flavors: [AUTH_SYS]
            ]
        );
    }

    #[test]
    fn golden_export_list() {
        assert_eq!(encode_exports(std::iter::empty()), [0, 0, 0, 0]);
        assert_eq!(
            encode_exports(["a", "bc"].into_iter()),
            [
                0, 0, 0, 1, 0, 0, 0, 2, b'/', b'a', 0, 0, 0, 0, 0, 0, // "/a", no groups
                0, 0, 0, 1, 0, 0, 0, 3, b'/', b'b', b'c', 0, 0, 0, 0, 0, // "/bc", no groups
                0, 0, 0, 0, // end
            ]
        );
    }

    #[test]
    fn golden_dump_list() {
        assert_eq!(encode_dump(std::iter::empty()), [0, 0, 0, 0]);
        assert_eq!(
            encode_dump([("10.0.0.1", "/a")].into_iter()),
            [
                0, 0, 0, 1, // another entry
                0, 0, 0, 8, b'1', b'0', b'.', b'0', b'.', b'0', b'.', b'1', // hostname
                0, 0, 0, 2, b'/', b'a', 0, 0, // directory
                0, 0, 0, 0, // end
            ]
        );
    }
}
