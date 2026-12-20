// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Mohamed-DN and NeroFS contributors
// Additional permission under AGPL-3.0 section 7: NeroFS Plugin Exception 1.0 (LICENSE-EXCEPTION.md)

//! Data planes (Native File Mode, Virtual Object Mode), the IoBackend abstraction, chunking, cache and remote drivers.
//!
//! Status: the storage I/O seam and the confined Native File Mode plane are **Implemented** in
//! WP-1.4 (`plan/phase-1/WP-1.4.md`); Virtual Object Mode, chunking, cache and remote drivers are
//! **Planned** (Phase 2).
//!
//! - [`backend`]: the [`IoBackend`] trait, [`IoFile`] with the sticky sync failure (INV-2), the
//!   [`Pending`] completion.
//! - [`pool`]: [`BlockingPool`], the default backend (dedicated threads, bounded queue).
//! - `uring` (Linux, feature `io-uring`): `UringBackend`, the opt-in io_uring backend (WP-1.7b).
//! - [`path`]: [`RelPath`], client paths validated before any syscall.
//! - `native` (Linux): `NativePlane`, Native File Mode confined to one root directory with
//!   `openat2` or a verified `O_NOFOLLOW` walk.
//! - `testing` (feature `test-util`): `FaultyFile`, a host file that injects sync failures.

pub mod backend;
mod errno;
#[cfg(target_os = "linux")]
pub mod native;
pub mod object;
pub mod path;
pub mod pool;
#[cfg(any(test, feature = "test-util"))]
pub mod testing;
#[cfg(all(target_os = "linux", feature = "io-uring"))]
pub mod uring;
// Linux only (the plane needs openat2); clippy recognises a plain #[cfg(test)] as test code.
#[cfg(test)]
mod tests;

pub use backend::{
    FailLatch, HostFile, IoBackend, IoClass, IoContext, IoFile, MutationGuard, Pending, SyncKind,
    SyncTicket,
};
#[cfg(target_os = "linux")]
pub use native::{
    Access, Attr, DirEntry, FileKind, HostSpace, NativeFile, NativePlane, ResolvePolicy, SetAttr,
};
pub use path::RelPath;
pub use pool::{BlockingPool, BlockingPoolConfig};
#[cfg(all(target_os = "linux", feature = "io-uring"))]
pub use uring::{UringBackend, UringConfig};
