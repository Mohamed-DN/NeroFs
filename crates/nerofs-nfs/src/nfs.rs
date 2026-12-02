// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Mohamed-DN and NeroFS contributors
// Additional permission under AGPL-3.0 section 7: NeroFS Plugin Exception 1.0 (LICENSE-EXCEPTION.md)

//! The NFS program (100003) as far as MB-2a goes (R-MB2-17): version 3, the NULL procedure and
//! `PROC_UNAVAIL` for everything else. MB-2b replaces the body of [`NfsProgram::call`]; the seam,
//! the version range and the NULL procedure stay.
//!
//! NULL does not authenticate the connection (R-MB2-9).

use crate::program::{CallCtx, ProcOutcome, Program, ProgramFuture};
use crate::xdr::XdrReader;

/// The NFS program number (RFC 1813).
pub const NFS_PROGRAM: u32 = 100_003;
/// The only version served.
pub const NFS_VERSION: u32 = 3;

/// The stub NFS program.
#[derive(Debug, Default, Clone, Copy)]
pub struct NfsProgram;

impl NfsProgram {
    /// The program.
    #[must_use]
    pub const fn new() -> Self {
        Self
    }
}

impl Program for NfsProgram {
    fn number(&self) -> u32 {
        NFS_PROGRAM
    }

    fn versions(&self) -> (u32, u32) {
        (NFS_VERSION, NFS_VERSION)
    }

    fn call<'a>(&'a self, _ctx: &'a CallCtx, procedure: u32, args: &'a [u8]) -> ProgramFuture<'a> {
        Box::pin(async move {
            match procedure {
                0 => match XdrReader::new(args).finish() {
                    Ok(()) => ProcOutcome::Results(Vec::new()),
                    Err(_) => ProcOutcome::GarbageArgs,
                },
                _ => ProcOutcome::ProcUnavail,
            }
        })
    }
}
