// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Mohamed-DN and NeroFS contributors
// Additional permission under AGPL-3.0 section 7: NeroFS Plugin Exception 1.0 (LICENSE-EXCEPTION.md)

//! NeroFS server library: listeners behind the network gate, the protocol handler seam and the
//! server lifecycle (WP-MB1). The binary (`main.rs`) is the composition root that registers
//! handlers and installs signals.
//!
//! Status: **Implemented** (listeners, gate, limits, idle timeout, drain; MB-2a: the RPC adapter,
//! MOUNT v3 and rpcbind through [`NfsStack`], datasets opened at start and closed at shutdown). A
//! listener whose protocol has no handler refuses to start.
//!
//! Order of events for every connection (ADR-0008, TM-NW-01, TM-MP-02):
//! 1. `accept()` returns the stream and the peer address.
//! 2. The peer address (never the stream) goes to the [`nerofs_security::NetworkGate`]. A peer in
//!    the `unknown` zone or in a zone the listener does not serve is closed here: the stream is
//!    dropped, nothing was read, nothing is written, no handler is called.
//! 3. The per-listener and per-peer connection limits are checked; over a limit the stream is
//!    dropped.
//! 4. Only now is the stream wrapped in a [`ConnStream`] (pre-authentication idle timeout) and
//!    given to the protocol handler.

mod admin;
mod admin_socket;
mod alerts;
mod alerts_neronet;
mod audit;
mod backup_image;
mod conn;
mod datasets;
mod hardening;
mod key_copies;
mod limits;
mod listen;
mod logging;
mod maintenance;
mod many_changes;
mod memory;
mod metrics;
mod neronet;
mod nfs_stack;
mod scrub;
mod server;
mod snapshots;
mod spaces;
mod storage;
mod store_answers;
mod tls;
mod verify_copy;
mod verify_packs;

pub use admin::{AdminChannel, shares};
pub use alerts::{Alert, AlertCode, AlertFiles, Alerts, OpenAlerts, Severity};
pub use alerts_neronet::{NeroNetAlerts, NeroNetState, NeroNetTask, NotTaken};
pub use audit::{
    AuditLine, AuditPage, AuditQuery, AuditSample, AuditSettings, Record, Recorder, ShownName,
};
pub use conn::{
    AcceptedConnection, AuthHandle, ConnStream, HandlerFuture, HandlerRegistry, ProtocolHandler,
};
pub use datasets::{
    AdminDataset, DATASET_ID_FILE, FailedDataset, FolderNow, ObjectVfs, OpenDataset, RealEngine,
    RealVfs, ScheduleNow, SnapshotsNow, check_datasets, semantic_profile,
};
pub use hardening::harden_process;
pub use key_copies::worker::{
    WORKER, run_worker, stop_waiting_for_workers, use_worker_processes, workers_left,
};
pub use key_copies::{
    KeyCopyReport, KeyCopySample, KeyCopyState, KeysPrint, RootKeySource, check_root_key,
    give_up_key_copies, prepare_key_copies, restore_keys, save_key_copy,
};
pub use limits::LimitsSample;
pub use logging::{AUDIT_TARGET, level_filter, log_filter};
pub use many_changes::{Ended, IncidentShown, ManyChangesSample, NoSnapshot};
pub use metrics::{DatasetSample, HealthSource, MetricsHandler};
pub use nfs_stack::{NfsHandler, NfsStack};
pub use scrub::{ScrubActivity, ScrubSample, ScrubView};
pub use server::{
    DRAIN_TIMEOUT, DrainReport, GateStats, Server, ServerOptions, ShutdownHandle, StatsSnapshot,
};
pub use snapshots::{SnapshotSample, SnapshotTrouble};
pub use spaces::{SpaceError, Spaces};
pub use storage::{StorageServices, generate_kek_file};
pub use store_answers::StoreSample;
pub use verify_copy::{VerifyReport, verify_copies};
pub use verify_packs::{DamagedPack, PacksReport, verify_packs};
