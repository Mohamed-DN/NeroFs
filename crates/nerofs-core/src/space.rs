// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Mohamed-DN and NeroFS contributors
// Additional permission under AGPL-3.0 section 7: NeroFS Plugin Exception 1.0 (LICENSE-EXCEPTION.md)

//! Free space of host file systems, as the stores report it to each other (OQ-5).

/// Room on the host file system under one store.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct HostRoom {
    /// Size of the file system in bytes.
    pub total_bytes: u64,
    /// Bytes an unprivileged process may still use.
    pub avail_bytes: u64,
    /// Allocation unit in bytes: a small file takes at least this much.
    pub block_bytes: u64,
    /// File slots (inodes) of the file system; `u64::MAX` if it has no fixed number.
    pub total_files: u64,
    /// File slots an unprivileged process may still use; `u64::MAX` as above.
    pub avail_files: u64,
    /// Identifies the file system (`st_dev`): stores with the same value share the room.
    pub device: u64,
}
