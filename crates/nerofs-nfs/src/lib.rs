// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Mohamed-DN and NeroFS contributors
// Additional permission under AGPL-3.0 section 7: NeroFS Plugin Exception 1.0 (LICENSE-EXCEPTION.md)

//! ONC RPC, XDR and the NFS protocol family (NFSv3, MOUNT, NLM/NSM, later NFSv4.x).
//!
//! Status: **Experimental** (WP-MB2a). Implemented so far: the XDR codec ([`xdr`]), RPC record
//! marking, call and reply headers, AUTH_NULL and AUTH_SYS ([`record`], [`rpc`]), the
//! connection driver with bounded in-flight requests and a per-reply write deadline ([`conn`]),
//! MAC-protected file handles ([`handle`]), MOUNT v3 ([`mount`]) and a minimal rpcbind
//! ([`rpcbind`]). The NFSv3 procedures are **Planned** (MB-2b): program 100003 answers NULL and
//! `PROC_UNAVAIL` ([`nfs`]).
//!
//! The crate is protocol only: it never opens a socket and never names the metadata engine. The
//! server (`nerofs-server`) accepts connections behind the network gate, implements
//! [`export::Dataset`] over the VFS and hands each connection to [`conn::serve_connection`].

pub mod audit;
pub mod conn;
pub mod export;
pub mod handle;
pub mod mount;
pub mod nfs;
pub mod program;
pub mod record;
pub mod rpc;
pub mod rpcbind;
pub mod secure_file;
pub mod xdr;

pub use conn::{CloseReason, ConnOptions, serve_connection};
pub use export::{
    BlockingGate, ConnContext, Dataset, Export, ExportTable, MountTable, NfsEndpoint, NodeRef,
    PortTable, Resolved,
};
pub use handle::{FileHandle, HandleError, HandleKeys, HandleRegistry, load_or_create_keys};
pub use mount::MountProgram;
pub use nfs::NfsProgram;
pub use program::{CallCtx, Handling, ProcOutcome, Program, ProgramFuture, RpcService};
pub use rpcbind::RpcbindProgram;
