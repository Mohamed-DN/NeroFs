// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Mohamed-DN and NeroFS contributors
// Additional permission under AGPL-3.0 section 7: NeroFS Plugin Exception 1.0 (LICENSE-EXCEPTION.md)

//! Virtual file system: operations, semantic profiles, ACL evaluation and the unified state manager.
//!
//! Status: **Experimental**. So far: the VFS of one `posix` dataset (`vfs`: operations, mutation
//! path, overlay, applier, checkpoint, failure states and recovery, WP-1.5), the data seam
//! (`data`: `DataStore`, plus `SimData` with feature `test-util`), its production adapter over the
//! native storage plane (`data_native`, Linux), the journal record codec (`record`) and the
//! independent reference model (`model`, feature `test-util`) that the property tests compare the
//! production implementation against.

mod carve;
pub mod crypto;
pub mod data;
#[cfg(target_os = "linux")]
pub mod data_native;
pub mod data_object;
pub mod data_scrub;

#[cfg(any(test, feature = "test-util"))]
pub mod model;

pub mod record;
pub mod state;
pub mod vfs;

pub use crypto::DatasetCrypto;

pub use state::{
    ByteRange, IoMode, LeaseId, LeaseState, LockClass, LockMode, LockOwner, NfsLockEnforcement,
    OpenId, PendingBreakInfo, ProtocolKind, ShareAccess, ShareMode, StateConfig, StateConflict,
    StateManager, StateSnapshot,
};
pub use vfs::{
    ApplierMode, Attr, DirEntry, DirPage, DrainReport, FailureCause, FileType, Gone, Limits, Moved,
    PathConf, SetAttr, SetTime, StatFs, Vfs, VfsOptions, VfsStats, WriteReply,
};
