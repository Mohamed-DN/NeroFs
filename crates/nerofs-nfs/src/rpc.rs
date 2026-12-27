// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Mohamed-DN and NeroFS contributors
// Additional permission under AGPL-3.0 section 7: NeroFS Plugin Exception 1.0 (LICENSE-EXCEPTION.md)

//! ONC RPC v2 messages (RFC 5531): call header parsing, credentials and reply encoding
//! (WP-MB2, R-MB2-7, R-MB2-8).

use crate::xdr::{XdrError, XdrReader, XdrWriter};

/// The only RPC protocol version.
pub const RPC_VERSION: u32 = 2;
/// Longest opaque_auth body (RFC 5531 section 8.2: `MAX_AUTH_BYTES`).
pub const MAX_AUTH_BYTES: usize = 400;
/// Longest AUTH_SYS machine name (RFC 5531 appendix A).
pub const MAX_MACHINE_NAME: usize = 255;
/// Most supplementary groups in an AUTH_SYS credential.
pub const MAX_AUTH_SYS_GIDS: usize = 16;

/// Authentication flavour `AUTH_NONE` (`AUTH_NULL`).
pub const AUTH_NONE: u32 = 0;
/// Authentication flavour `AUTH_SYS` (`AUTH_UNIX`).
pub const AUTH_SYS: u32 = 1;
/// Authentication flavour `AUTH_TLS` (RFC 9289): only asks for TLS, see [`crate::starttls`].
pub const AUTH_TLS: u32 = 7;

const CALL: u32 = 0;
const REPLY: u32 = 1;
const MSG_ACCEPTED: u32 = 0;
const MSG_DENIED: u32 = 1;
const RPC_MISMATCH: u32 = 0;
const AUTH_ERROR: u32 = 1;

/// `auth_stat` values this server sends.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum AuthStat {
    /// `AUTH_BADCRED`: the credential is unusable (bad body, unsupported flavour).
    BadCred = 1,
    /// `AUTH_BADVERF`: the verifier is unusable.
    BadVerf = 3,
    /// `AUTH_TOOWEAK`: the call has to come through TLS.
    TooWeak = 5,
}

/// `accept_stat` values of an accepted reply that is not `SUCCESS`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum AcceptError {
    /// The program is not served here.
    ProgUnavail,
    /// The program is served, not in this version (`low`, `high` supported).
    ProgMismatch {
        /// Lowest version supported.
        low: u32,
        /// Highest version supported.
        high: u32,
    },
    /// The procedure does not exist.
    ProcUnavail,
    /// The arguments do not decode.
    GarbageArgs,
    /// The server failed to execute the call.
    SystemErr,
}

/// An `opaque_auth`: a flavour and its body.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct OpaqueAuth<'a> {
    /// Flavour number.
    pub flavor: u32,
    /// Body, at most [`MAX_AUTH_BYTES`].
    pub body: &'a [u8],
}

/// A parsed call header and the procedure arguments behind it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Call<'a> {
    /// Transaction id.
    pub xid: u32,
    /// Program number.
    pub program: u32,
    /// Program version.
    pub version: u32,
    /// Procedure number.
    pub procedure: u32,
    /// Credential.
    pub cred: OpaqueAuth<'a>,
    /// Verifier (not checked: AUTH_NONE and AUTH_SYS verifiers carry nothing to check).
    pub verf: OpaqueAuth<'a>,
    /// The XDR-encoded procedure arguments (the rest of the record).
    pub args: &'a [u8],
}

/// Why a record is not an answerable call.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum CallError {
    /// Too short to hold a call header (or no xid): nothing can be answered; close.
    Truncated,
    /// A message that is not a CALL (a REPLY from a client): drop it.
    NotACall {
        /// Its xid.
        xid: u32,
    },
    /// `rpcvers` is not 2: `MSG_DENIED / RPC_MISMATCH`.
    RpcMismatch {
        /// Its xid.
        xid: u32,
    },
    /// The credential or verifier cannot be read: `MSG_DENIED / AUTH_ERROR`.
    Auth {
        /// Its xid.
        xid: u32,
        /// The status to send.
        stat: AuthStat,
    },
}

fn opaque_auth<'a>(r: &mut XdrReader<'a>) -> Result<OpaqueAuth<'a>, XdrError> {
    let flavor = r.u32()?;
    let body = r.opaque(MAX_AUTH_BYTES)?;
    Ok(OpaqueAuth { flavor, body })
}

/// Parses the call header of a record (R-MB2-7).
///
/// # Errors
///
/// A [`CallError`] saying how the record is to be treated.
pub fn parse_call(record: &[u8]) -> Result<Call<'_>, CallError> {
    let mut r = XdrReader::new(record);
    let xid = r.u32().map_err(|_| CallError::Truncated)?;
    let mtype = r.u32().map_err(|_| CallError::Truncated)?;
    if mtype != CALL {
        return Err(CallError::NotACall { xid });
    }
    let rpcvers = r.u32().map_err(|_| CallError::Truncated)?;
    if rpcvers != RPC_VERSION {
        return Err(CallError::RpcMismatch { xid });
    }
    let program = r.u32().map_err(|_| CallError::Truncated)?;
    let version = r.u32().map_err(|_| CallError::Truncated)?;
    let procedure = r.u32().map_err(|_| CallError::Truncated)?;
    let cred = opaque_auth(&mut r).map_err(|_| CallError::Auth {
        xid,
        stat: AuthStat::BadCred,
    })?;
    let verf = opaque_auth(&mut r).map_err(|_| CallError::Auth {
        xid,
        stat: AuthStat::BadVerf,
    })?;
    Ok(Call {
        xid,
        program,
        version,
        procedure,
        cred,
        verf,
        args: r.rest(),
    })
}

/// A decoded AUTH_SYS credential (RFC 5531 appendix A).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AuthSys {
    /// Arbitrary client-chosen id.
    pub stamp: u32,
    /// Length of the machine name (the name itself is not kept: it is client-asserted text).
    pub machine_name_len: usize,
    /// The asserted uid.
    pub uid: u32,
    /// The asserted gid.
    pub gid: u32,
    /// The asserted supplementary gids (at most 16).
    pub gids: Vec<u32>,
}

/// Decodes an AUTH_SYS body, consuming it exactly.
///
/// # Errors
///
/// An [`XdrError`] for a bad length, more than 16 gids or trailing bytes.
pub fn parse_auth_sys(body: &[u8]) -> Result<AuthSys, XdrError> {
    let mut r = XdrReader::new(body);
    let stamp = r.u32()?;
    let machine = r.string(MAX_MACHINE_NAME)?;
    let uid = r.u32()?;
    let gid = r.u32()?;
    let n = r.array_len(MAX_AUTH_SYS_GIDS, 4)?;
    let mut gids = Vec::with_capacity(n);
    for _ in 0..n {
        gids.push(r.u32()?);
    }
    r.finish()?;
    Ok(AuthSys {
        stamp,
        machine_name_len: machine.len(),
        uid,
        gid,
        gids,
    })
}

/// Encodes an AUTH_SYS body (clients in tests; the server never sends one).
#[must_use]
pub fn encode_auth_sys(stamp: u32, machine: &[u8], uid: u32, gid: u32, gids: &[u32]) -> Vec<u8> {
    let mut w = XdrWriter::new();
    w.u32(stamp).string(machine).u32(uid).u32(gid);
    w.u32(u32::try_from(gids.len()).unwrap_or(u32::MAX));
    for g in gids {
        w.u32(*g);
    }
    w.finish().unwrap_or_default()
}

/// The identity a call carries.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Credential {
    /// AUTH_NONE: the anonymous principal.
    Anonymous,
    /// AUTH_SYS: asserted by the client (trusted only inside a trusted zone).
    Sys(AuthSys),
}

impl Call<'_> {
    /// Interprets the credential: AUTH_NONE (empty body) or AUTH_SYS (valid body). Every other
    /// flavour, and an unusable body, is `AUTH_BADCRED`; there is no fallback to anonymous
    /// (R-MB2-8).
    ///
    /// # Errors
    ///
    /// [`AuthStat::BadCred`].
    pub fn credential(&self) -> Result<Credential, AuthStat> {
        match self.cred.flavor {
            AUTH_NONE if self.cred.body.is_empty() => Ok(Credential::Anonymous),
            AUTH_SYS => parse_auth_sys(self.cred.body)
                .map(Credential::Sys)
                .map_err(|_| AuthStat::BadCred),
            _ => Err(AuthStat::BadCred),
        }
    }
}

/// How an export treats the identity of a caller.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SquashPolicy {
    /// Map uid 0 and gid 0 to the anonymous ids.
    pub root_squash: bool,
    /// Map every caller to the anonymous ids.
    pub all_squash: bool,
    /// Anonymous uid.
    pub anon_uid: u32,
    /// Anonymous gid.
    pub anon_gid: u32,
}

/// The identity after the export's policy was applied (what the VFS is asked to check).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Principal {
    /// Effective uid.
    pub uid: u32,
    /// Effective gid.
    pub gid: u32,
    /// Effective supplementary gids.
    pub gids: Vec<u32>,
    /// Whether the client can have listed every group: AUTH_SYS has room for 16.
    pub gids_complete: bool,
}

/// The id that stands for no user and no group.
const INVALID_ID: u32 = u32::MAX;

impl Principal {
    /// Applies `policy` to a credential (R-MB2-8): anonymous callers get the anonymous ids; with
    /// root squash, uid 0 and gid 0 become the anonymous ids and gid 0 leaves the supplementary
    /// list; with all squash every caller is anonymous. The invalid id `0xffff_ffff` is always
    /// treated as anonymous.
    #[must_use]
    pub fn squash(cred: &Credential, policy: &SquashPolicy) -> Self {
        let sys = match cred {
            Credential::Sys(sys) if !policy.all_squash => sys,
            Credential::Sys(_) | Credential::Anonymous => {
                return Self {
                    uid: policy.anon_uid,
                    gid: policy.anon_gid,
                    gids: Vec::new(),
                    gids_complete: true,
                };
            }
        };
        let refused = |id: u32| id == INVALID_ID || (policy.root_squash && id == 0);
        Self {
            uid: if refused(sys.uid) {
                policy.anon_uid
            } else {
                sys.uid
            },
            gid: if refused(sys.gid) {
                policy.anon_gid
            } else {
                sys.gid
            },
            gids: sys.gids.iter().copied().filter(|g| !refused(*g)).collect(),
            gids_complete: sys.gids.len() < MAX_AUTH_SYS_GIDS,
        }
    }

    /// The caller as the VFS checks it.
    ///
    /// # Errors
    ///
    /// `InvalidArgument` for more groups than a VFS principal holds.
    pub fn for_vfs(&self) -> nerofs_core::Result<nerofs_core::principal::Principal> {
        let p = nerofs_core::principal::Principal::new(self.uid, self.gid, &self.gids)?;
        Ok(if self.gids_complete {
            p
        } else {
            p.with_incomplete_groups()
        })
    }
}

fn reply_header(xid: u32) -> XdrWriter {
    let mut w = XdrWriter::with_record_mark();
    w.u32(xid).u32(REPLY);
    w
}

/// A complete record (with record mark) for an accepted reply whose status is `SUCCESS`; `results`
/// are the XDR-encoded procedure results.
#[must_use]
pub fn reply_success(xid: u32, results: &[u8]) -> Vec<u8> {
    let mut w = reply_header(xid);
    w.u32(MSG_ACCEPTED).u32(AUTH_NONE).u32(0).u32(0);
    w.fixed_opaque(results);
    w.finish_record().unwrap_or_default()
}

/// A complete record for the answer to an `AUTH_TLS` probe: the handshake may start (RFC 9289
/// section 4.1).
#[must_use]
pub fn reply_starttls(xid: u32) -> Vec<u8> {
    let mut w = reply_header(xid);
    w.u32(MSG_ACCEPTED)
        .u32(AUTH_NONE)
        .opaque(b"STARTTLS")
        .u32(0);
    w.finish_record().unwrap_or_default()
}

/// A complete record for an accepted reply that is not `SUCCESS`.
#[must_use]
pub fn reply_accept_error(xid: u32, error: AcceptError) -> Vec<u8> {
    let mut w = reply_header(xid);
    w.u32(MSG_ACCEPTED).u32(AUTH_NONE).u32(0);
    match error {
        AcceptError::ProgUnavail => {
            w.u32(1);
        }
        AcceptError::ProgMismatch { low, high } => {
            w.u32(2).u32(low).u32(high);
        }
        AcceptError::ProcUnavail => {
            w.u32(3);
        }
        AcceptError::GarbageArgs => {
            w.u32(4);
        }
        AcceptError::SystemErr => {
            w.u32(5);
        }
    }
    w.finish_record().unwrap_or_default()
}

/// A complete record for `MSG_DENIED / RPC_MISMATCH` (this server speaks version 2 only).
#[must_use]
pub fn reply_rpc_mismatch(xid: u32) -> Vec<u8> {
    let mut w = reply_header(xid);
    w.u32(MSG_DENIED)
        .u32(RPC_MISMATCH)
        .u32(RPC_VERSION)
        .u32(RPC_VERSION);
    w.finish_record().unwrap_or_default()
}

/// A complete record for `MSG_DENIED / AUTH_ERROR`.
#[must_use]
pub fn reply_auth_error(xid: u32, stat: AuthStat) -> Vec<u8> {
    let mut w = reply_header(xid);
    w.u32(MSG_DENIED).u32(AUTH_ERROR).u32(stat as u32);
    w.finish_record().unwrap_or_default()
}

/// A call as a record body, for tests and the fuzz targets' seeds (no record mark).
#[must_use]
pub fn encode_call(
    xid: u32,
    program: u32,
    version: u32,
    procedure: u32,
    cred: (u32, &[u8]),
    args: &[u8],
) -> Vec<u8> {
    let mut w = XdrWriter::new();
    w.u32(xid)
        .u32(CALL)
        .u32(RPC_VERSION)
        .u32(program)
        .u32(version)
        .u32(procedure);
    w.u32(cred.0).opaque(cred.1);
    w.u32(AUTH_NONE).opaque(&[]);
    w.fixed_opaque(args);
    w.finish().unwrap_or_default()
}

#[cfg(test)]
mod tests {
    use super::{
        AcceptError, AuthStat, CallError, Credential, Principal, SquashPolicy, encode_auth_sys,
        encode_call, parse_auth_sys, parse_call, reply_accept_error, reply_auth_error,
        reply_rpc_mismatch, reply_success,
    };

    #[test]
    fn golden_call_header() {
        let call = encode_call(0x1234_5678, 100_005, 3, 1, (0, &[]), &[0, 0, 0, 9]);
        assert_eq!(
            call,
            [
                0x12, 0x34, 0x56, 0x78, // xid
                0, 0, 0, 0, // CALL
                0, 0, 0, 2, // rpcvers
                0, 1, 0x86, 0xa5, // 100005
                0, 0, 0, 3, // version
                0, 0, 0, 1, // procedure
                0, 0, 0, 0, 0, 0, 0, 0, // cred AUTH_NONE, empty body
                0, 0, 0, 0, 0, 0, 0, 0, // verf AUTH_NONE, empty body
                0, 0, 0, 9, // args
            ]
        );
        let parsed = parse_call(&call).unwrap();
        assert_eq!(
            (parsed.xid, parsed.program, parsed.version, parsed.procedure),
            (0x1234_5678, 100_005, 3, 1)
        );
        assert_eq!(parsed.args, [0, 0, 0, 9]);
        assert_eq!(parsed.credential().unwrap(), Credential::Anonymous);
    }

    #[test]
    fn golden_auth_sys() {
        let body = encode_auth_sys(1, b"host", 1000, 100, &[10, 20]);
        assert_eq!(
            body,
            [
                0, 0, 0, 1, // stamp
                0, 0, 0, 4, b'h', b'o', b's', b't', // machine
                0, 0, 3, 0xe8, // uid 1000
                0, 0, 0, 100, // gid
                0, 0, 0, 2, 0, 0, 0, 10, 0, 0, 0, 20, // gids
            ]
        );
        let sys = parse_auth_sys(&body).unwrap();
        assert_eq!(
            (sys.uid, sys.gid, sys.gids.as_slice()),
            (1000, 100, &[10, 20][..])
        );
        assert_eq!(sys.machine_name_len, 4);
        let call = encode_call(1, 100_005, 3, 0, (1, &body), &[]);
        assert!(matches!(
            parse_call(&call).unwrap().credential().unwrap(),
            Credential::Sys(_)
        ));
    }

    #[test]
    fn unusable_credentials_are_badcred() {
        // 17 gids.
        let gids = [0u32; 17];
        let body = encode_auth_sys(0, b"h", 1, 1, &gids);
        let call = encode_call(1, 100_005, 3, 0, (1, &body), &[]);
        assert_eq!(
            parse_call(&call).unwrap().credential(),
            Err(AuthStat::BadCred)
        );
        // Trailing byte inside the body.
        let mut body = encode_auth_sys(0, b"h", 1, 1, &[]);
        body.extend([0, 0, 0, 0]);
        let call = encode_call(1, 100_005, 3, 0, (1, &body), &[]);
        assert_eq!(
            parse_call(&call).unwrap().credential(),
            Err(AuthStat::BadCred)
        );
        // Machine name of 256 bytes.
        let body = encode_auth_sys(0, &[b'a'; 256], 1, 1, &[]);
        let call = encode_call(1, 100_005, 3, 0, (1, &body), &[]);
        assert_eq!(
            parse_call(&call).unwrap().credential(),
            Err(AuthStat::BadCred)
        );
        // AUTH_NONE with a body, AUTH_SHORT (2), AUTH_DH (3), RPCSEC_GSS (6).
        for (flavor, body) in [
            (0u32, &[1u8, 2, 3, 4][..]),
            (2, &[]),
            (3, &[]),
            (6, &[]),
            (77, &[]),
        ] {
            let call = encode_call(1, 100_005, 3, 0, (flavor, body), &[]);
            assert_eq!(
                parse_call(&call).unwrap().credential(),
                Err(AuthStat::BadCred),
                "flavor {flavor}"
            );
        }
    }

    #[test]
    fn header_errors_are_classified() {
        let good = encode_call(7, 100_005, 3, 0, (0, &[]), &[]);
        // Every prefix shorter than the fixed words cannot be answered.
        for cut in 0..24 {
            assert_eq!(
                parse_call(&good[..cut]),
                Err(CallError::Truncated),
                "cut {cut}"
            );
        }
        // A reply from the client is dropped.
        let mut reply = good.clone();
        reply[7] = 1;
        assert_eq!(parse_call(&reply), Err(CallError::NotACall { xid: 7 }));
        // rpcvers 3.
        let mut v3 = good.clone();
        v3[11] = 3;
        assert_eq!(parse_call(&v3), Err(CallError::RpcMismatch { xid: 7 }));
        // A credential body longer than 400 bytes, and longer than the record.
        let big = vec![0u8; 404];
        let call = encode_call(7, 100_005, 3, 0, (1, &big), &[]);
        assert_eq!(
            parse_call(&call),
            Err(CallError::Auth {
                xid: 7,
                stat: AuthStat::BadCred
            })
        );
        // A record that ends inside the credential.
        assert_eq!(
            parse_call(&good[..28]),
            Err(CallError::Auth {
                xid: 7,
                stat: AuthStat::BadCred
            })
        );
        // A record that ends inside the verifier.
        assert_eq!(
            parse_call(&good[..36]),
            Err(CallError::Auth {
                xid: 7,
                stat: AuthStat::BadVerf
            })
        );
    }

    #[test]
    fn golden_replies() {
        // SUCCESS with a 4-byte result.
        assert_eq!(
            reply_success(0xaabb_ccdd, &[0, 0, 0, 5]),
            [
                0x80, 0, 0, 28, // record mark: last, 28 bytes
                0xaa, 0xbb, 0xcc, 0xdd, // xid
                0, 0, 0, 1, // REPLY
                0, 0, 0, 0, // MSG_ACCEPTED
                0, 0, 0, 0, 0, 0, 0, 0, // verifier AUTH_NONE
                0, 0, 0, 0, // SUCCESS
                0, 0, 0, 5, // results
            ]
        );
        let head = |xid: u8, len: u8| vec![0x80, 0, 0, len, 0, 0, 0, xid, 0, 0, 0, 1, 0, 0, 0, 0];
        let accepted = |xid: u8, len: u8, tail: &[u8]| {
            let mut v = head(xid, len);
            v.extend([0, 0, 0, 0, 0, 0, 0, 0]);
            v.extend(tail);
            v
        };
        assert_eq!(
            reply_accept_error(1, AcceptError::ProgUnavail),
            accepted(1, 24, &[0, 0, 0, 1])
        );
        assert_eq!(
            reply_accept_error(2, AcceptError::ProgMismatch { low: 3, high: 3 }),
            accepted(2, 32, &[0, 0, 0, 2, 0, 0, 0, 3, 0, 0, 0, 3])
        );
        assert_eq!(
            reply_accept_error(3, AcceptError::ProcUnavail),
            accepted(3, 24, &[0, 0, 0, 3])
        );
        assert_eq!(
            reply_accept_error(4, AcceptError::GarbageArgs),
            accepted(4, 24, &[0, 0, 0, 4])
        );
        assert_eq!(
            reply_accept_error(5, AcceptError::SystemErr),
            accepted(5, 24, &[0, 0, 0, 5])
        );
        // MSG_DENIED / RPC_MISMATCH(2, 2).
        assert_eq!(
            reply_rpc_mismatch(6),
            [
                0x80, 0, 0, 24, 0, 0, 0, 6, 0, 0, 0, 1, // xid, REPLY
                0, 0, 0, 1, // MSG_DENIED
                0, 0, 0, 0, // RPC_MISMATCH
                0, 0, 0, 2, 0, 0, 0, 2,
            ]
        );
        // MSG_DENIED / AUTH_ERROR / AUTH_BADCRED and AUTH_BADVERF.
        assert_eq!(
            reply_auth_error(7, AuthStat::BadCred),
            [
                0x80, 0, 0, 20, 0, 0, 0, 7, 0, 0, 0, 1, 0, 0, 0, 1, 0, 0, 0, 1, 0, 0, 0, 1
            ]
        );
        assert_eq!(reply_auth_error(8, AuthStat::BadVerf)[23], 3);
    }

    #[test]
    fn all_squash_and_the_reserved_id_are_anonymous() {
        let cred = |uid, gid, gids: &[u32]| {
            let body = encode_auth_sys(0, b"h", uid, gid, gids);
            Credential::Sys(parse_auth_sys(&body).unwrap())
        };
        let policy = |all_squash| SquashPolicy {
            root_squash: false,
            all_squash,
            anon_uid: 65534,
            anon_gid: 65533,
        };
        let anonymous = Principal {
            uid: 65534,
            gid: 65533,
            gids: Vec::new(),
            gids_complete: true,
        };
        for c in [cred(1000, 1000, &[4]), cred(0, 0, &[0])] {
            assert_eq!(Principal::squash(&c, &policy(true)), anonymous);
        }
        // (uid_t)-1 is never an identity, with any policy.
        let c = cred(u32::MAX, u32::MAX, &[u32::MAX, 7]);
        assert_eq!(
            Principal::squash(&c, &policy(false)),
            Principal {
                gids: vec![7],
                ..anonymous
            }
        );
    }

    #[test]
    fn root_squash_maps_root_and_leaves_others() {
        let policy = SquashPolicy {
            root_squash: true,
            all_squash: false,
            anon_uid: 65534,
            anon_gid: 65533,
        };
        let sys = |uid, gid, gids: &[u32]| {
            Credential::Sys(parse_auth_sys(&encode_auth_sys(0, b"h", uid, gid, gids)).unwrap())
        };
        let p = Principal::squash(&sys(0, 0, &[0, 5]), &policy);
        assert_eq!((p.uid, p.gid, p.gids), (65534, 65533, vec![5]));
        let p = Principal::squash(&sys(1000, 0, &[7]), &policy);
        assert_eq!((p.uid, p.gid, p.gids), (1000, 65533, vec![7]));
        let p = Principal::squash(&sys(0, 100, &[]), &policy);
        assert_eq!((p.uid, p.gid), (65534, 100));
        let p = Principal::squash(&Credential::Anonymous, &policy);
        assert_eq!((p.uid, p.gid, p.gids), (65534, 65533, vec![]));
        let open = SquashPolicy {
            root_squash: false,
            ..policy
        };
        let p = Principal::squash(&sys(0, 0, &[0]), &open);
        assert_eq!((p.uid, p.gid, p.gids), (0, 0, vec![0]));
        // The invalid id is nobody, with or without squash.
        for policy in [&policy, &open] {
            let p = Principal::squash(&sys(u32::MAX, u32::MAX, &[u32::MAX, 5]), policy);
            assert_eq!((p.uid, p.gid, p.gids), (65534, 65533, vec![5]));
        }
        // A full list may be a cut one, whatever the squash removes from it.
        for (n, complete) in [(15, true), (16, false)] {
            let p = Principal::squash(&sys(1, 1, &vec![0; n]), &policy);
            assert_eq!(p.for_vfs().unwrap().groups_complete(), complete);
        }
        // AUTH_NONE is never root, with or without squash.
        let p = Principal::squash(&Credential::Anonymous, &open);
        assert_eq!(p.uid, 65534);
    }
}
