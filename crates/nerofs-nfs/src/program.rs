// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Mohamed-DN and NeroFS contributors
// Additional permission under AGPL-3.0 section 7: NeroFS Plugin Exception 1.0 (LICENSE-EXCEPTION.md)

//! The `Program` seam and the RPC dispatcher (WP-MB2: R-MB2-3, R-MB2-7).

use std::future::Future;
use std::pin::Pin;
use std::sync::Arc;

use tokio::sync::Notify;

use crate::audit::LogLimiter;
use crate::export::ConnContext;
use crate::rpc::{
    AcceptError, AuthStat, CallError, Credential, parse_call, reply_accept_error, reply_auth_error,
    reply_rpc_mismatch, reply_success,
};
use crate::waiting::Held;

/// What a procedure produced.
#[derive(Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum ProcOutcome {
    /// `SUCCESS` with these XDR-encoded results.
    Results(Vec<u8>),
    /// The same for a call that returns data, which counts until its reply is written.
    Data(Vec<u8>, Held),
    /// The procedure does not exist in this program version.
    ProcUnavail,
    /// The arguments do not decode (including trailing bytes).
    GarbageArgs,
    /// A duplicate of a request that is still running (R-MB2-12): nothing is sent.
    Drop,
    /// The server failed to execute the call (nothing about the cause goes on the wire).
    SystemErr,
    /// The dataset does not answer and the call was not started (`NFS3ERR_JUKEBOX`). `NfsProgram`
    /// turns it into the failure body of the procedure, outside the duplicate request cache.
    Busy,
    /// Too many replies wait to be written and the call was not started: the connection driver asks
    /// again once there is room ([`crate::waiting`]).
    Later,
}

/// Tells the connection driver that a call has the permits of its dataset and runs.
#[derive(Debug, Clone, Default)]
pub(crate) struct Runs(Arc<Notify>);

impl Runs {
    pub(crate) fn mark(&self) {
        self.0.notify_one();
    }

    /// Completes once after [`Self::mark`], also an earlier one. One waiter.
    pub(crate) async fn marked(&self) {
        self.0.notified().await;
    }
}

/// What a program is told about a call.
#[derive(Debug)]
pub struct CallCtx {
    /// The connection (zone, addresses, authentication hook).
    pub conn: Arc<ConnContext>,
    /// The identity the call carries.
    pub credential: Credential,
    /// Program version of the call (inside the program's supported range).
    pub version: u32,
    /// Transaction id.
    pub xid: u32,
    pub(crate) runs: Runs,
}

impl CallCtx {
    /// A call that no connection driver waits for.
    pub fn new(conn: Arc<ConnContext>, credential: Credential, version: u32, xid: u32) -> Self {
        Self {
            conn,
            credential,
            version,
            xid,
            runs: Runs::default(),
        }
    }
}

/// The future a program returns.
pub type ProgramFuture<'a> = Pin<Box<dyn Future<Output = ProcOutcome> + Send + 'a>>;

/// One RPC program (MOUNT, NFS, rpcbind).
pub trait Program: Send + Sync {
    /// The program number.
    fn number(&self) -> u32;

    /// The lowest and highest version served.
    fn versions(&self) -> (u32, u32);

    /// Executes procedure `procedure` with the XDR-encoded `args`.
    fn call<'a>(&'a self, ctx: &'a CallCtx, procedure: u32, args: &'a [u8]) -> ProgramFuture<'a>;
}

/// What the connection driver does with a record after dispatch.
#[derive(Debug, PartialEq, Eq)]
pub enum Handling {
    /// Send this complete record (record mark included).
    Reply(Vec<u8>),
    /// The same for a call that returned data, which counts until the record is written.
    Data(Vec<u8>, Held),
    /// Nothing to send; keep the connection.
    Drop,
    /// The call was not started: ask again once there is room for its reply.
    Later,
    /// The record cannot be answered and the stream is suspect: close the connection.
    Close,
}

/// The programs a listener serves.
pub struct RpcService {
    programs: Vec<Arc<dyn Program>>,
    log: LogLimiter,
}

impl std::fmt::Debug for RpcService {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("RpcService")
            .field(
                "programs",
                &self.programs.iter().map(|p| p.number()).collect::<Vec<_>>(),
            )
            .finish()
    }
}

impl RpcService {
    /// A service answering for `programs`; any other program is `PROG_UNAVAIL`.
    #[must_use]
    pub fn new(programs: Vec<Arc<dyn Program>>) -> Self {
        Self {
            programs,
            log: LogLimiter::new(),
        }
    }

    /// Whether `version` of `program` is answered here.
    pub(crate) fn serves(&self, program: u32, version: u32) -> bool {
        self.programs
            .iter()
            .filter(|p| p.number() == program)
            .map(|p| p.versions())
            .any(|(low, high)| (low..=high).contains(&version))
    }

    /// Logs a protocol error at `warn`, rate limited, with no payload bytes (R-MB2-19).
    pub(crate) fn protocol_error(&self, conn: &ConnContext, reason: &str) {
        if let Some(suppressed_before) = self.log.allow() {
            tracing::warn!(
                listener = %conn.listener,
                peer = %conn.peer_ip(),
                reason,
                suppressed_before,
                "RPC protocol error"
            );
        }
    }

    /// Handles one complete record (R-MB2-7): header, credential, program, version, procedure.
    pub async fn handle_record(&self, conn: &Arc<ConnContext>, record: &[u8]) -> Handling {
        self.handle(conn, record, &Runs::default()).await
    }

    /// [`Self::handle_record`], which marks `runs` when the call runs on its dataset.
    pub(crate) async fn handle(
        &self,
        conn: &Arc<ConnContext>,
        record: &[u8],
        runs: &Runs,
    ) -> Handling {
        let call = match parse_call(record) {
            Ok(call) => call,
            Err(CallError::Truncated) => {
                self.protocol_error(conn, "record too short for an RPC call header");
                return Handling::Close;
            }
            Err(CallError::NotACall { .. }) => {
                self.protocol_error(conn, "message is not an RPC call");
                return Handling::Drop;
            }
            Err(CallError::RpcMismatch { xid }) => {
                self.protocol_error(conn, "RPC version is not 2");
                return Handling::Reply(reply_rpc_mismatch(xid));
            }
            Err(CallError::Auth { xid, stat }) => {
                self.protocol_error(conn, "unusable credential or verifier");
                return Handling::Reply(reply_auth_error(xid, stat));
            }
        };
        let credential = match call.credential() {
            // What the client says about itself does not count where the network says who it is.
            Ok(claimed) => conn.identity().cloned().unwrap_or(claimed),
            Err(stat) => {
                self.protocol_error(conn, "unusable credential");
                return Handling::Reply(reply_auth_error(call.xid, stat));
            }
        };
        // Clients of NFSv3 mount and unmount in clear text also when the files go through TLS.
        if conn.must_use_tls() && call.procedure != 0 && call.program != crate::mount::MOUNT_PROGRAM
        {
            self.protocol_error(conn, "call in clear text on a listener that requires TLS");
            return Handling::Reply(reply_auth_error(call.xid, AuthStat::TooWeak));
        }
        let Some(program) = self.programs.iter().find(|p| p.number() == call.program) else {
            return Handling::Reply(reply_accept_error(call.xid, AcceptError::ProgUnavail));
        };
        let (low, high) = program.versions();
        if call.version < low || call.version > high {
            return Handling::Reply(reply_accept_error(
                call.xid,
                AcceptError::ProgMismatch { low, high },
            ));
        }
        let ctx = CallCtx {
            conn: Arc::clone(conn),
            credential,
            version: call.version,
            xid: call.xid,
            runs: runs.clone(),
        };
        match program.call(&ctx, call.procedure, call.args).await {
            ProcOutcome::Results(results) => Handling::Reply(reply_success(call.xid, &results)),
            ProcOutcome::Data(results, held) => {
                Handling::Data(reply_success(call.xid, &results), held)
            }
            ProcOutcome::ProcUnavail => {
                Handling::Reply(reply_accept_error(call.xid, AcceptError::ProcUnavail))
            }
            ProcOutcome::GarbageArgs => {
                Handling::Reply(reply_accept_error(call.xid, AcceptError::GarbageArgs))
            }
            ProcOutcome::Drop => Handling::Drop,
            ProcOutcome::Later => Handling::Later,
            ProcOutcome::SystemErr | ProcOutcome::Busy => {
                Handling::Reply(reply_accept_error(call.xid, AcceptError::SystemErr))
            }
        }
    }
}
