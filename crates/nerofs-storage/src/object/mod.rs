// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Mohamed-DN and NeroFS contributors
// Additional permission under AGPL-3.0 section 7: NeroFS Plugin Exception 1.0 (LICENSE-EXCEPTION.md)

//! Virtual Object Mode data plane primitives (`WP-2.1c`, `ADR-0014` D2–D5):
//!
//! - [`cdc`]: deterministic seeded FastCDC content-defined chunking (`K_d.cdc`).
//! - [`pack`]: versioned local pack files (`NFPK`) with BLAKE3-verified header, index, and footer.
//! - [`manifest`]: chunk manifests (`NFMF`) with explicit holes (`INV-3`) and keyless Merkle roots
//!   (`I-01`).
//! - [`tier`]: size-bounded local tier (`LocalTier`), `PackBackend`, `FsPackBackend`, and the
//!   `SimObject` simulator (`B-P2-10` kill writeback fidelity, `T-K1` corruption hooks).
//! - [`remote_object`]: self-describing `NFRO` remote pack objects (`I-04`, `TM-RP-02`).
//! - [`remote`]: `RemoteStore` trait, `S3Config`/`RemoteSecret`, and `SimRemote` (`T-C5`).
//! - [`cache`]: bounded deterministic `ChunkReadCache` with sequential prefetch tracking.
//! - [`remote_tier`]: `HealthGate` offline mode, `RemoteCatalog`, and `RemoteBridge` (`INV-5`).
//! - `damage` (feature `test-util`): the `T-K1` damage kinds applied to simulated packs and objects.
//! - [`repair`], [`salvage`], [`remote_repair`]: restaging verified chunks out of damaged packs, on
//!   either tier, into new ones (WP-2.5b).
//! - [`scrub`]: resumable scrub steps over both tiers (WP-2.5b).
//! - [`gc`]: GC policy, monotonic grace-period tracker (`T-O6`), hold registry, and reports.

pub mod cache;
pub mod cdc;
#[cfg(any(test, feature = "test-util"))]
pub mod damage;
pub mod gc;
pub mod manifest;
pub mod pack;
pub mod remote;
pub mod remote_object;
pub mod remote_repair;
pub mod remote_tier;
pub mod repair;
#[cfg(feature = "s3")]
pub mod s3;
pub mod salvage;
pub mod scrub;
pub mod tier;

#[cfg(test)]
mod repair_tests;
#[cfg(test)]
mod testkit;
#[cfg(test)]
mod tk1_tests;

pub use cache::{CacheStats, ChunkReadCache};
pub use cdc::{ChunkPolicy, FastCdc};
#[cfg(any(test, feature = "test-util"))]
pub use damage::{DAMAGE_BLOCK, RawDamage};
pub use gc::{
    CarveHoldGuard, DEFAULT_COMPACTION_DEAD_RATIO_PCT, DEFAULT_GC_GRACE,
    DEFAULT_MAX_ORPHAN_RECLAIM_PER_PASS, DrainHoldGuard, GcCandidate, GcHolds, GcPolicy, GcReport,
    GcTracker, OrphanObject, PurgeReport, ReconcileReport, RepairHoldGuard,
};
pub use manifest::{
    ChunkRef, Extent, ExtentKind, FLAG_HAS_SLICES, HASH_ALG_BLAKE3, MANIFEST_HEADER_LEN,
    MANIFEST_MAGIC, MANIFEST_VERSION, Manifest, ReadSpan, TAG_ALG_BLAKE3_KEYED,
};
pub use pack::{
    PACK_ENTRY_LEN, PACK_FOOTER_LEN, PACK_FOOTER_MAGIC, PACK_FORMAT, PACK_HEADER_LEN, PACK_MAGIC,
    PackBuilder, PackFooter, PackHeader, PackIndex, PackSpan, parse_pack_footer, parse_pack_header,
    parse_pack_index, read_pack_index, read_verified_chunk, verify_pack_bytes,
};
pub use remote::{
    ObjectMeta, PutOpts, PutReceipt, RemoteCaps, RemoteHealth, RemoteSecret, RemoteStore, S3Config,
};
#[cfg(any(test, feature = "test-util"))]
pub use remote::{RemoteFault, SimRemote, StoredVersion};
pub use remote_object::{
    MIN_INNER_PACK_LEN, REMOTE_FOOTER_LEN, REMOTE_OBJECT_MAGIC, REMOTE_OBJECT_VERSION,
    RemoteObjectFooter, encode_remote_object, encode_remote_object_with_index, parse_remote_footer,
    parse_remote_object_key, remote_dataset_prefix, remote_object_key, verify_remote_object_bytes,
};
pub use remote_repair::{RemoteRepair, RemoteRepairSource};
pub use remote_tier::{
    DEFAULT_OFFLINE_COOLDOWN, DrainedPack, HealthGate, MAX_PACK_CHUNKS, RemoteBridge,
    RemoteCatalog, RemoteChunkEntry, RemoteTierConfig,
};
pub use repair::{
    LiveNow, NoRepairSource, PackEvacuation, RepairSource, RepairedPack, ReservedBytes,
};
#[cfg(feature = "s3")]
pub use s3::S3RemoteStore;
pub use salvage::{SalvageScan, salvage_scan};
pub use scrub::{
    DEFAULT_SCRUB_STEP_BYTES, DEFAULT_SCRUB_STEP_OBJECTS, ScrubBudget, ScrubCursor, ScrubFinding,
    ScrubItem, ScrubStep, ScrubTier, ScrubVerdict,
};
pub use tier::{
    CompactedLocalPack, CompactionOutcome, FsPackBackend, LocalPackSummary, LocalTier, PackBackend,
    QuarantinedPack, ReadPath, SkippedPack,
};
#[cfg(any(test, feature = "test-util"))]
pub use tier::{SimObject, SimObjectCrashMode, SimReadFault};
