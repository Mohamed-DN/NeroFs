// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Mohamed-DN and NeroFS contributors
// Additional permission under AGPL-3.0 section 7: NeroFS Plugin Exception 1.0 (LICENSE-EXCEPTION.md)

//! Decoder for `nerofs.toml` (`docs/CONFIGURATION.md`, `DEPLOYMENT_ARCHITECTURE.md` §2.2).
//!
//! Rules:
//! - The Rust types below are the schema. Every table rejects unknown keys, so a misspelt key is an
//!   error, never a silently ignored setting (DittoFS kept inert keys; WP-1.1 ruling 3).
//! - `config_version` is required at the top level. This binary reads schema 1 (`[log]` only) and
//!   schema 2 (adds `[[zone]]`, `[[listener]]`, `[[dataset]]`; WP-MB1 ruling R-MB1-1). A
//!   syntactically valid file written for a newer schema is refused with an upgrade message before
//!   any schema check (unknown keys, values), so new keys in it are not reported as typos.
//! - Input is bounded ([`MAX_CONFIG_BYTES`]) and must be UTF-8. Errors carry line and column
//!   whenever the problem has a position. Nesting depth is bounded by the TOML parser's recursion
//!   limit (tested at the size limit).
//! - Cross-table rules (a listener needs bound zones, NFS only in trusted zones, no ambiguous
//!   prefixes, disjoint dataset directories) are checked by [`Config::validate`], which the
//!   decoder always runs (ADR-0008).
//! - Core does no I/O: the caller reads the file and passes the bytes.
//!
//! Threat: a hostile or malformed config file (THREAT_MODEL TM-CF-01), and a zone table that
//! widens exposure by mistake (TM-NW-02, TM-NW-03). The decoder is fuzzed
//! (`fuzz/fuzz_targets/config_decode.rs`, ROADMAP A6).

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::net::IpAddr;
use std::ops::Range;
use std::path::{Path, PathBuf};

use serde::Deserialize;

use crate::error::{Error, ErrorKind};
use crate::net::{Cidr, canonical};

/// Largest accepted config file.
pub const MAX_CONFIG_BYTES: usize = 1024 * 1024;

/// The newest schema version this binary reads (and the one new files should declare).
pub const CONFIG_VERSION: u32 = 2;

/// The oldest schema version this binary still reads. Schema 1 is the subset `config_version`
/// plus `[log]` of schema 2 (WP-MB1 ruling R-MB1-1).
pub const MIN_CONFIG_VERSION: u32 = 1;

/// Most `[[zone]]` tables.
pub const MAX_ZONES: usize = 64;
/// Most CIDRs in one zone.
pub const MAX_CIDRS_PER_ZONE: usize = 256;
/// Most `[[listener]]` tables.
pub const MAX_LISTENERS: usize = 32;
/// Most zones bound to one listener.
pub const MAX_ZONES_PER_LISTENER: usize = 64;
/// Most `[[dataset]]` tables.
pub const MAX_DATASETS: usize = 64;
/// Longest zone, listener or dataset name.
pub const MAX_NAME_LEN: usize = 32;
/// The reserved name of the zone no rule matched (ADR-0008); nothing can bind it.
pub const UNKNOWN_ZONE: &str = "unknown";

/// Default `max_connections` of a listener (`MINI-BETA.md` T-L6).
pub const DEFAULT_MAX_CONNECTIONS: u32 = 256;
/// Most `max_connections` of a listener: every connection is an open file, and the packaged service has
/// this many (`LimitNOFILE`).
pub const MAX_CONNECTIONS_LIMIT: u32 = 65_536;
/// Default `max_connections_per_peer` of a listener (T-L6).
pub const DEFAULT_MAX_CONNECTIONS_PER_PEER: u32 = 16;
/// Default `pre_auth_idle_timeout_secs` of a listener (T-L6).
pub const DEFAULT_PRE_AUTH_IDLE_TIMEOUT_SECS: u32 = 30;
/// Largest accepted `pre_auth_idle_timeout_secs`.
pub const MAX_PRE_AUTH_IDLE_TIMEOUT_SECS: u32 = 3600;

/// Most `[[export]]` tables (R-MB2-13).
pub const MAX_EXPORTS: usize = 256;
/// Longest export `path` in bytes (R-MB2-13).
pub const MAX_EXPORT_PATH_BYTES: usize = 1024;
/// Longest component of an export `path` in bytes.
pub const MAX_EXPORT_COMPONENT_BYTES: usize = 255;
/// Most `[[neronet.person]]` tables.
pub const MAX_PEOPLE: usize = 4096;
/// Most supplementary groups of a person: one fewer than `AUTH_SYS` holds, so that the list is known
/// to be complete.
pub const MAX_PERSON_GROUPS: usize = 15;
/// Longest NeroNet person id in bytes.
pub const MAX_PERSON_ID_BYTES: usize = 128;
/// Longest network interface name in bytes (Linux `IFNAMSIZ` less the terminator).
const MAX_INTERFACE_BYTES: usize = 15;
/// Largest accepted `max_spaces` of `[spaces]`: each open space is an export.
pub const MAX_SPACES: u32 = 1024;
/// What the names of the exports of the spaces begin with. No `[[export]]` may be called so.
pub const SPACE_EXPORT_PREFIX: &str = "space-";
/// The word in `versions_shares` for the spaces of `[spaces]`, all of them.
pub const ALL_SPACES: &str = "spaces";
/// Default `first_id` of `[spaces]`: a range that neither accounts nor containers get from Linux and systemd.
pub const DEFAULT_FIRST_SPACE_ID: u32 = 1_900_000_000;
/// Smallest accepted `first_id`: the ids below belong to accounts, and 65534 is `nobody`.
pub const MIN_SPACE_ID: u32 = 100_000;
/// Largest accepted `first_id`.
const MAX_FIRST_SPACE_ID: u32 = 2_000_000_000;
/// The highest id a space can have. Beyond it systemd and signed numbers begin.
pub const MAX_SPACE_ID: u32 = 2_100_000_000;
/// Default `anon_uid` and `anon_gid` of an export (`nobody`).
pub const DEFAULT_ANON_ID: u32 = 65534;

/// Most `[[key_holder]]` tables.
pub const MAX_KEY_HOLDERS: usize = 16;
/// Most `[[s3]]` tables.
pub const MAX_S3_REMOTES: usize = 16;
/// Default `gc_interval_secs` of an object-mode dataset (one hour).
pub const DEFAULT_GC_INTERVAL_SECS: u32 = 3600;
/// Default `gc_grace_secs` of an object-mode dataset (one hour).
pub const DEFAULT_GC_GRACE_SECS: u32 = 3600;
/// Default `drain_interval_secs` of a dataset with an S3 copy.
pub const DEFAULT_DRAIN_INTERVAL_SECS: u32 = 60;
/// Default `interval_days` of `[dataset.scrub]`.
pub const DEFAULT_SCRUB_INTERVAL_DAYS: u32 = 30;
/// Default `max_mib_per_second` of `[dataset.scrub]`.
pub const DEFAULT_SCRUB_MIB_PER_SECOND: u32 = 32;
/// Default `remote_interval_days` of `[dataset.scrub]`.
pub const DEFAULT_SCRUB_REMOTE_INTERVAL_DAYS: u32 = 7;
/// Longest accepted interval of `[dataset.scrub]`.
pub const MAX_SCRUB_INTERVAL_DAYS: u32 = 365;
/// Largest accepted `max_mib_per_second` of `[dataset.scrub]`.
pub const MAX_SCRUB_MIB_PER_SECOND: u32 = 4096;
/// Largest accepted maintenance interval or grace period (30 days).
pub const MAX_MAINTENANCE_SECS: u32 = 30 * 24 * 3600;
/// Most snapshots that a `[dataset.snapshots]` table keeps. The library has the same limit.
pub const MAX_SCHEDULED_SNAPSHOTS: u32 = 200;
/// Default `files` of `[dataset.many_changes]`.
pub const DEFAULT_MANY_CHANGES: u32 = 200;
/// Default `files_a_day` of `[dataset.many_changes]`.
pub const DEFAULT_MANY_CHANGES_A_DAY: u32 = 1000;
/// Smallest and largest accepted number of files in `[dataset.many_changes]`.
pub const MANY_CHANGES_RANGE: std::ops::RangeInclusive<u32> = 10..=1_000_000;
/// Largest accepted `local_capacity_gib` (1 PiB).
pub const MAX_LOCAL_CAPACITY_GIB: u64 = 1024 * 1024;
/// Default `request_timeout_secs` of an `[[s3]]` table.
pub const DEFAULT_S3_TIMEOUT_SECS: u32 = 30;

/// A validated server configuration.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
#[non_exhaustive]
pub struct Config {
    /// Schema version the file declared: [`MIN_CONFIG_VERSION`] to [`CONFIG_VERSION`].
    pub config_version: u32,
    /// Logging (`[log]`).
    #[serde(default)]
    pub log: LogConfig,
    /// The local admin channel (`[admin]`), schema 2. None by default: no socket exists.
    #[serde(default)]
    pub admin: Option<AdminConfig>,
    /// Network zones (`[[zone]]`), schema 2.
    #[serde(default, rename = "zone")]
    pub zones: Vec<ZoneConfig>,
    /// Listeners (`[[listener]]`), schema 2. None by default: nothing is opened.
    #[serde(default, rename = "listener")]
    pub listeners: Vec<ListenerConfig>,
    /// Datasets (`[[dataset]]`), schema 2.
    #[serde(default, rename = "dataset")]
    pub datasets: Vec<DatasetConfig>,
    /// NFS exports (`[[export]]`), schema 2 (WP-MB2, R-MB2-13).
    #[serde(default, rename = "export")]
    pub exports: Vec<ExportConfig>,
    /// Key holders for encrypted datasets (`[[key_holder]]`), schema 2 (ADR-0014 D2).
    #[serde(default, rename = "key_holder")]
    pub key_holders: Vec<KeyHolderConfig>,
    /// S3-compatible object stores (`[[s3]]`), schema 2 (WP-2.2a).
    #[serde(default, rename = "s3")]
    pub s3: Vec<S3RemoteConfig>,
    /// NeroNet as the source of who is calling (`[neronet]`), schema 2. Off when absent.
    #[serde(default)]
    pub neronet: Option<NeroNetConfig>,
    /// Spaces that are made while the server runs (`[spaces]`), schema 2. Off when absent.
    #[serde(default)]
    pub spaces: Option<SpacesConfig>,
    /// The records of who changed what (`[audit]`), schema 2. None when absent.
    #[serde(default)]
    pub audit: Option<AuditConfig>,
}

impl Default for Config {
    fn default() -> Self {
        Self {
            config_version: CONFIG_VERSION,
            log: LogConfig::default(),
            admin: None,
            zones: Vec::new(),
            listeners: Vec::new(),
            datasets: Vec::new(),
            exports: Vec::new(),
            key_holders: Vec::new(),
            s3: Vec::new(),
            neronet: None,
            spaces: None,
            audit: None,
        }
    }
}

/// The `[neronet]` table: in one zone, the NeroNet node on this host says which person a device
/// stands for, and that person's ids replace the ones the client claims.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
#[non_exhaustive]
pub struct NeroNetConfig {
    /// The zone whose peers must be vouched for. Its listeners serve no other zone.
    pub zone: String,
    /// The node's whois socket (absolute path).
    pub socket: PathBuf,
    /// The overlay's network interface. The listeners of the zone accept from it only: the node
    /// vouches for packets that came through its tunnel, not for a source address on another
    /// interface.
    pub interface: String,
    /// The people who may connect, with their ids here (`[[neronet.person]]`).
    #[serde(default, rename = "person")]
    pub people: Vec<PersonConfig>,
}

/// A `[[neronet.person]]` table.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
#[non_exhaustive]
pub struct PersonConfig {
    /// The person's NeroNet id (such as `usr-7`).
    pub id: String,
    /// Their uid (not 0).
    pub uid: u32,
    /// Their gid (not 0).
    pub gid: u32,
    /// Their supplementary gids (at most [`MAX_PERSON_GROUPS`], none 0).
    #[serde(default)]
    pub groups: Vec<u32>,
}

/// The `[admin]` table: the local channel that `nerofs` talks to (ADR-0020). It is a path, so no
/// configuration can put the channel on the network.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
#[non_exhaustive]
pub struct AdminConfig {
    /// The Unix socket the server creates.
    pub socket: PathBuf,
    /// A second socket that only shows and changes nothing, for the group of its directory: the owner's web
    /// page (ADR-0022). None by default.
    #[serde(default)]
    pub view_socket: Option<PathBuf>,
    /// A third socket, for the group of its directory: people see and get back their own old versions of files
    /// through it, each with the rights that their share gives them. None by default.
    #[serde(default)]
    pub versions_socket: Option<PathBuf>,
    /// The shares that `versions_socket` answers for: names of `[[export]]` tables with one person behind each, or
    /// [`ALL_SPACES`].
    #[serde(default)]
    pub versions_shares: Vec<String>,
}

/// The `[audit]` table: which datasets keep a record of who changed and deleted what (`plan/phase-3/WP-3-AUDIT.md`).
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
#[non_exhaustive]
pub struct AuditConfig {
    /// The `[[dataset]]` tables that are recorded.
    pub datasets: Vec<String>,
    /// Whether it is also recorded who only opened a file.
    #[serde(default)]
    pub opened: bool,
    /// Whether a change is reported as done only when its record is on disk, and refused while none can be written.
    #[serde(default)]
    pub strict: bool,
    /// How many days the record is kept, if there is room.
    #[serde(default = "default_audit_days")]
    pub keep_days: u32,
    /// Largest size of the record of one dataset in MiB.
    #[serde(default = "default_audit_size")]
    pub max_size_mib: u64,
    /// A socket for the group of its directory, through which the web console reads the records. None by default.
    #[serde(default)]
    pub socket: Option<PathBuf>,
}

const fn default_audit_days() -> u32 {
    90
}

const fn default_audit_size() -> u64 {
    1024
}

/// Most days that a record is kept.
const MAX_AUDIT_DAYS: u32 = 3660;
/// Smallest size of a record in MiB: each of its two halves needs some segments.
const MIN_AUDIT_MIB: u64 = 128;
/// Largest size of a record in MiB.
const MAX_AUDIT_MIB: u64 = 1 << 20;

/// The `[spaces]` table: file spaces of one person each, made and closed while the server runs (ADR-0023). The
/// limits here hold for every request, whoever sends it.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
#[non_exhaustive]
pub struct SpacesConfig {
    /// The `[[dataset]]` that holds the spaces and nothing else.
    pub dataset: String,
    /// The zones that may mount a space: this machine only, because a mount asks for no password.
    pub zones: Vec<String>,
    /// Most spaces, closed ones included.
    pub max_spaces: u32,
    /// Largest limit of one space in GiB.
    pub max_space_gib: u64,
    /// Most GiB that the limits of all spaces may add up to, closed ones included.
    pub max_total_gib: u64,
    /// The user id of the first space; each new one gets a higher id, and none is used twice.
    #[serde(default = "default_first_space_id")]
    pub first_id: u32,
    /// Whom the clients of a space are told as the owner of its files, in place of the id of the space. Samba compares
    /// the owner with the user it runs as. Together with [`SpacesConfig::shown_gid`] or not at all; it gives no right.
    #[serde(default)]
    pub shown_uid: Option<u32>,
    /// The same for the group.
    #[serde(default)]
    pub shown_gid: Option<u32>,
    /// A Unix socket for the program that brings the orders. It can list, make and close spaces and set their
    /// limits, and nothing else. None by default.
    #[serde(default)]
    pub socket: Option<PathBuf>,
}

const fn default_first_space_id() -> u32 {
    DEFAULT_FIRST_SPACE_ID
}

/// A `[[zone]]` table: a named set of network prefixes (ADR-0008).
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
#[non_exhaustive]
pub struct ZoneConfig {
    /// Zone name (`[a-z][a-z0-9_-]{0,31}`, not `unknown`).
    pub name: String,
    /// Prefixes that belong to the zone (`address/prefix`, 1 to [`MAX_CIDRS_PER_ZONE`]).
    pub cidrs: Vec<Cidr>,
    /// Whether the admin marks the zone trusted: only trusted zones may carry NFS (AUTH_SYS) until
    /// Kerberos or TLS exists (ADR-0008). Default `false`.
    #[serde(default)]
    pub trusted: bool,
}

impl ZoneConfig {
    /// A zone built in code (tests, tools). Not validated: [`Config::validate`] and the network
    /// gate check names, prefixes and conflicts.
    #[must_use]
    pub fn new(name: impl Into<String>, trusted: bool, cidrs: Vec<Cidr>) -> Self {
        Self {
            name: name.into(),
            cidrs,
            trusted,
        }
    }
}

/// The protocol a listener speaks.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Deserialize)]
#[serde(rename_all = "lowercase")]
#[non_exhaustive]
pub enum Protocol {
    /// NFS: MOUNT v3 and NFSv3 over ONC RPC (MB-2). AUTH_SYS trusts the network, so trusted zones
    /// only.
    Nfs,
    /// The minimal rpcbind of WP-MB2 (R-MB2-16): tells a client in a bound zone the port of the
    /// `nfs` listener it may use. Trusted zones only, like NFS.
    Rpcbind,
    /// Health and metrics over plain HTTP, read-only (`/healthz`, `/readyz`, `/metrics`). It has no
    /// authentication, so trusted zones only, and a loopback address unless the listener says
    /// `allow_remote`.
    Metrics,
}

impl Protocol {
    /// The name used in the config file and in logs.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Nfs => "nfs",
            Self::Rpcbind => "rpcbind",
            Self::Metrics => "metrics",
        }
    }

    /// Whether the protocol may only be bound to trusted zones (ADR-0008).
    #[must_use]
    pub const fn requires_trusted_zone(self) -> bool {
        match self {
            Self::Nfs | Self::Rpcbind | Self::Metrics => true,
        }
    }
}

impl fmt::Display for Protocol {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// A `[[listener]]` table: one socket, the zones allowed to connect to it and its limits.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
#[non_exhaustive]
pub struct ListenerConfig {
    /// Listener name (same syntax as zone names; unique).
    pub name: String,
    /// Protocol served.
    pub protocol: Protocol,
    /// Address to bind (an IP literal; `0.0.0.0` and `::` are explicit choices).
    pub address: IpAddr,
    /// TCP port; 0 asks the OS for a free one.
    pub port: u16,
    /// Zones whose peers may connect; at least one. A peer from any other zone is closed unread.
    pub zones: Vec<String>,
    /// Most simultaneous connections on this listener (default 256).
    #[serde(default = "default_max_connections")]
    pub max_connections: u32,
    /// Most simultaneous connections from one peer address on this listener (default 16).
    #[serde(default = "default_max_connections_per_peer")]
    pub max_connections_per_peer: u32,
    /// Seconds a connection may stay silent before its owner has authenticated it (default 30).
    #[serde(default = "default_pre_auth_idle_timeout_secs")]
    pub pre_auth_idle_timeout_secs: u32,
    /// Lets a `metrics` listener use an address that is not loopback (default `false`; an error on
    /// any other protocol). The endpoint is unencrypted and unauthenticated.
    #[serde(default)]
    pub allow_remote: bool,
    /// Offers or requires NFS over TLS (RFC 9289); only for the `nfs` protocol. Without it everything
    /// goes in clear text.
    #[serde(default)]
    pub tls: Option<ListenerTls>,
}

/// The `tls` table of a listener.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
#[non_exhaustive]
pub struct ListenerTls {
    /// The server's certificate, followed by those between it and its CA (PEM).
    pub cert_file: PathBuf,
    /// Its private key (PEM), a secret file.
    pub key_file: PathBuf,
    /// Refuse every NFS call in clear text (default `true`). `false` serves both kinds.
    #[serde(default = "default_tls_required")]
    pub required: bool,
    /// Only clients with a certificate of one of these CAs (PEM). Without it clients show none.
    #[serde(default)]
    pub client_ca_file: Option<PathBuf>,
}

const fn default_tls_required() -> bool {
    true
}

const fn default_max_connections() -> u32 {
    DEFAULT_MAX_CONNECTIONS
}

const fn default_max_connections_per_peer() -> u32 {
    DEFAULT_MAX_CONNECTIONS_PER_PEER
}

const fn default_pre_auth_idle_timeout_secs() -> u32 {
    DEFAULT_PRE_AUTH_IDLE_TIMEOUT_SECS
}

/// Default permission bits for a newly created dataset's root directory (R-MB2-45).
pub const DEFAULT_ROOT_MODE: u32 = 0o755;

/// A `[[dataset]]` table: the three directories of one dataset (`DEPLOYMENT_ARCHITECTURE.md` §2.1).
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
#[non_exhaustive]
pub struct DatasetConfig {
    /// Dataset name (same syntax as zone names; unique).
    pub name: String,
    /// Journal directory (absolute).
    pub journal_dir: PathBuf,
    /// Metadata directory (absolute).
    pub metadata_dir: PathBuf,
    /// Data directory (absolute).
    pub data_dir: PathBuf,
    /// Owner uid applied once when the dataset is created (default 0; ignored afterwards, R-MB2-45).
    #[serde(default)]
    pub root_uid: u32,
    /// Owner gid applied once when the dataset is created (default 0; ignored afterwards, R-MB2-45).
    #[serde(default)]
    pub root_gid: u32,
    /// Octal mode applied once when the dataset is created (default `"0755"`; permission bits only,
    /// ignored afterwards, R-MB2-45).
    #[serde(default = "default_root_mode")]
    pub root_mode: String,
    /// How file data is stored. Fixed when the dataset is created.
    #[serde(default)]
    pub mode: DataMode,
    /// Encryption at rest, object mode only. Fixed when the dataset is created; on unless switched
    /// off (Q2-13). Read it with [`DatasetConfig::encrypted`].
    #[serde(default)]
    pub encryption: Option<bool>,
    /// The `[[key_holder]]` that protects the keys of an encrypted dataset.
    #[serde(default)]
    pub key_holder: Option<String>,
    /// The `[[s3]]` store that receives a copy of every pack (object mode only).
    #[serde(default)]
    pub s3: Option<String>,
    /// Allows `s3` on a dataset that is not encrypted: the store then holds readable data.
    #[serde(default)]
    pub allow_unencrypted_s3: bool,
    /// File name rules (Q2-17). Changed later only with `nerofs-server switch-profile`.
    #[serde(default)]
    pub profile: ProfileConfig,
    /// Most local space for file data, in GiB. Required in object mode.
    #[serde(default)]
    pub local_capacity_gib: Option<u64>,
    /// How files are cut into chunks (object mode only; default [`ChunkingConfig::Small`]).
    #[serde(default)]
    pub chunking: Option<ChunkingConfig>,
    /// Seconds between garbage collections, 0 for never (object mode only; default 3600).
    #[serde(default)]
    pub gc_interval_secs: Option<u32>,
    /// Seconds unreferenced data is kept before it is deleted (object mode only; default 3600).
    #[serde(default)]
    pub gc_grace_secs: Option<u32>,
    /// Seconds between uploads to the S3 store (only with `s3`; default 60).
    #[serde(default)]
    pub drain_interval_secs: Option<u32>,
    /// How the stored data is checked in the background.
    #[serde(default)]
    pub scrub: ScrubConfig,
    /// Snapshots by schedule (object mode only; without this table none is taken and none removed).
    #[serde(default)]
    pub snapshots: Option<SnapshotsConfig>,
    /// The alert when one user deletes or rewrites many old files at once (without this table nothing is counted).
    #[serde(default)]
    pub many_changes: Option<ManyChangesConfig>,
    /// The limits of every user who has none of their own (without this table such a user has none).
    #[serde(default)]
    pub default_limits: Option<DefaultLimitsConfig>,
}

/// A `[dataset.scrub]` table: the check of the stored data (`plan/phase-3/WP-3-SCRUB.md`).
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields, default)]
#[non_exhaustive]
pub struct ScrubConfig {
    /// Checks the dataset by itself (default `true`). `nerofs scrub start` works either way.
    pub enabled: bool,
    /// Days in which everything on the local disks is checked once (default 30).
    pub interval_days: u32,
    /// Most MiB read in one second (default 32).
    pub max_mib_per_second: u32,
    /// Days between two checks that every object in the S3 store is there and has the right size and
    /// footer, 0 for never (only with `s3`; default 7). Read it with [`ScrubConfig::remote_interval`].
    pub remote_interval_days: Option<u32>,
    /// Days in which every object in the S3 store is read completely, 0 for never (only with `s3`; default
    /// 0, because stores charge for it).
    pub remote_full_interval_days: Option<u32>,
}

impl Default for ScrubConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            interval_days: DEFAULT_SCRUB_INTERVAL_DAYS,
            max_mib_per_second: DEFAULT_SCRUB_MIB_PER_SECOND,
            remote_interval_days: None,
            remote_full_interval_days: None,
        }
    }
}

impl ScrubConfig {
    /// `remote_interval_days` with its default; 0 means never.
    #[must_use]
    pub fn remote_interval(&self) -> u32 {
        self.remote_interval_days
            .unwrap_or(DEFAULT_SCRUB_REMOTE_INTERVAL_DAYS)
    }

    /// `remote_full_interval_days` with its default; 0 means never.
    #[must_use]
    pub fn remote_full_interval(&self) -> u32 {
        self.remote_full_interval_days.unwrap_or(0)
    }
}

/// `[dataset.snapshots]`: how many snapshots of its own the schedule keeps. All four numbers are
/// required, because a forgotten one would mean "remove those".
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SnapshotsConfig {
    /// The last one of each of this many hours that have one.
    pub hourly: u16,
    /// Days, in UTC.
    pub daily: u16,
    /// Weeks, from Monday.
    pub weekly: u16,
    /// Months.
    pub monthly: u16,
    /// `false`: take new ones and remove none.
    #[serde(default = "default_expire")]
    pub expire: bool,
}

const fn default_expire() -> bool {
    true
}

/// `[dataset.many_changes]`: how many old files one user may delete or rewrite before the owner is told
/// (`plan/phase-3/WP-3-BRAKE.md`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields, default)]
#[non_exhaustive]
pub struct ManyChangesConfig {
    /// In ten minutes (default 200).
    pub files: u32,
    /// In 24 hours (default 1000).
    pub files_a_day: u32,
}

impl Default for ManyChangesConfig {
    fn default() -> Self {
        Self {
            files: DEFAULT_MANY_CHANGES,
            files_a_day: DEFAULT_MANY_CHANGES_A_DAY,
        }
    }
}

/// `[dataset.default_limits]`: what each user may use who has no limit of their own
/// (`plan/phase-3/WP-3-LIMITS.md`). At least one of the two.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DefaultLimitsConfig {
    /// Space, in GiB.
    #[serde(default)]
    pub space_gib: Option<u64>,
    /// Files, folders and links.
    #[serde(default)]
    pub files: Option<u64>,
}

/// How a dataset stores file data.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Deserialize)]
#[serde(rename_all = "lowercase")]
#[non_exhaustive]
pub enum DataMode {
    /// One host file per file (Native File Mode).
    #[default]
    Native,
    /// Verified chunks in pack files (Virtual Object Mode): needed for encryption and S3.
    Object,
}

impl DataMode {
    /// The name used in the config file and in logs.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Native => "native",
            Self::Object => "object",
        }
    }
}

/// File name rules of a dataset (ADR-0006).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Deserialize)]
#[serde(rename_all = "lowercase")]
#[non_exhaustive]
pub enum ProfileConfig {
    /// Case-sensitive, any byte except `/` and NUL.
    #[default]
    Posix,
    /// Case-insensitive, case-preserving; names Windows cannot represent are refused.
    Windows,
    /// Case-insensitive, case-preserving; names Windows cannot represent are allowed.
    Mixed,
}

/// Chunk sizes of an object-mode dataset.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Deserialize)]
#[serde(rename_all = "lowercase")]
#[non_exhaustive]
pub enum ChunkingConfig {
    /// Content-defined, about 256 KiB: a small change rewrites little.
    #[default]
    Small,
    /// Content-defined, about 4 MiB: less metadata, for large files written once.
    Large,
}

/// A `[[key_holder]]` table: where the wrapping keys of encrypted datasets live (ADR-0014 D2).
/// It names files that hold secrets; it never holds one.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
#[non_exhaustive]
pub struct KeyHolderConfig {
    /// Name (same syntax as zone names; unique).
    pub name: String,
    /// Kind of holder; decides which of the other keys are required.
    pub kind: KeyHolderKind,
    /// `local-file`: directory of the sealed key file (absolute, outside every dataset).
    #[serde(default)]
    pub dir: Option<PathBuf>,
    /// `local-file`: file with the root key, 64 hex digits (absolute, outside every dataset).
    #[serde(default)]
    pub kek_file: Option<PathBuf>,
    /// `local-file`: directory for the copies of the keys, on another file system than everything else
    /// (absolute). Without it a backup of these datasets cannot be made.
    #[serde(default)]
    pub copy_dir: Option<PathBuf>,
    /// `openbao`: server URL.
    #[serde(default)]
    pub url: Option<String>,
    /// `openbao`: mount path of the transit engine (default `transit`).
    #[serde(default)]
    pub mount: Option<String>,
    /// `openbao`: file with the access token (absolute).
    #[serde(default)]
    pub token_file: Option<PathBuf>,
    /// `openbao`: PEM file with the only CA to trust (default: the system's trust store).
    #[serde(default)]
    pub ca_file: Option<PathBuf>,
    /// `openbao`: allow a plain `http://` URL. For a lab only: keys cross the network in clear.
    #[serde(default)]
    pub allow_insecure_http_lab: bool,
}

/// Kinds of key holder.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "kebab-case")]
#[non_exhaustive]
pub enum KeyHolderKind {
    /// A sealed file on this machine.
    LocalFile,
    /// The transit engine of an OpenBao server.
    Openbao,
}

/// A [`KeyHolderConfig`] with the keys its kind needs.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum KeyHolderBackend<'a> {
    /// [`KeyHolderKind::LocalFile`].
    LocalFile {
        /// Directory of the sealed key file.
        dir: &'a Path,
        /// Root key file.
        kek_file: &'a Path,
        /// Directory for the copies of the keys.
        copy_dir: Option<&'a Path>,
    },
    /// [`KeyHolderKind::Openbao`].
    OpenBao {
        /// Server URL.
        url: &'a str,
        /// Transit mount path.
        mount: &'a str,
        /// Token file.
        token_file: &'a Path,
        /// Private CA bundle.
        ca_file: Option<&'a Path>,
        /// Whether `http://` is allowed.
        allow_insecure_http_lab: bool,
    },
}

impl KeyHolderConfig {
    /// The keys that belong to this table's `kind`.
    ///
    /// # Errors
    ///
    /// A [`ConfigError`] when a required key is missing or a key of another kind is set.
    pub fn backend(&self) -> Result<KeyHolderBackend<'_>, ConfigError> {
        let missing = |key: &str| {
            ConfigError::new(format!(
                "key_holder \"{}\": {key} is required for this kind",
                self.name
            ))
        };
        let foreign = |key: &str| {
            ConfigError::new(format!(
                "key_holder \"{}\": {key} does not apply to this kind",
                self.name
            ))
        };
        match self.kind {
            KeyHolderKind::LocalFile => {
                for (key, set) in [
                    ("url", self.url.is_some()),
                    ("mount", self.mount.is_some()),
                    ("token_file", self.token_file.is_some()),
                    ("ca_file", self.ca_file.is_some()),
                    ("allow_insecure_http_lab", self.allow_insecure_http_lab),
                ] {
                    if set {
                        return Err(foreign(key));
                    }
                }
                Ok(KeyHolderBackend::LocalFile {
                    dir: self.dir.as_deref().ok_or_else(|| missing("dir"))?,
                    kek_file: self
                        .kek_file
                        .as_deref()
                        .ok_or_else(|| missing("kek_file"))?,
                    copy_dir: self.copy_dir.as_deref(),
                })
            }
            KeyHolderKind::Openbao => {
                for (key, set) in [
                    ("dir", self.dir.is_some()),
                    ("kek_file", self.kek_file.is_some()),
                    ("copy_dir", self.copy_dir.is_some()),
                ] {
                    if set {
                        return Err(foreign(key));
                    }
                }
                Ok(KeyHolderBackend::OpenBao {
                    url: self.url.as_deref().ok_or_else(|| missing("url"))?,
                    mount: self.mount.as_deref().unwrap_or("transit"),
                    token_file: self
                        .token_file
                        .as_deref()
                        .ok_or_else(|| missing("token_file"))?,
                    ca_file: self.ca_file.as_deref(),
                    allow_insecure_http_lab: self.allow_insecure_http_lab,
                })
            }
        }
    }
}

/// An `[[s3]]` table: one S3-compatible object store. The credentials stay in their own file.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
#[non_exhaustive]
pub struct S3RemoteConfig {
    /// Name (same syntax as zone names; unique).
    pub name: String,
    /// Endpoint URL (`https://`).
    pub endpoint: String,
    /// Bucket name.
    pub bucket: String,
    /// Region (default `us-east-1`, which most compatible servers accept).
    #[serde(default = "default_s3_region")]
    pub region: String,
    /// Key prefix inside the bucket (default none).
    #[serde(default)]
    pub prefix: String,
    /// File with the credentials (absolute; see `docs/CONFIGURATION.md`).
    pub credentials_file: PathBuf,
    /// PEM file with the certificate authority of a private store (default: the system's).
    #[serde(default)]
    pub ca_file: Option<PathBuf>,
    /// Address the bucket as `endpoint/bucket` instead of `bucket.endpoint` (default `true`).
    #[serde(default = "default_path_style")]
    pub path_style: bool,
    /// Seconds one request may take (default 30).
    #[serde(default = "default_s3_timeout_secs")]
    pub request_timeout_secs: u32,
    /// Allow a plain `http://` endpoint. For a lab only.
    #[serde(default)]
    pub allow_insecure_http_lab: bool,
}

fn default_s3_region() -> String {
    "us-east-1".to_owned()
}

const fn default_path_style() -> bool {
    true
}

const fn default_s3_timeout_secs() -> u32 {
    DEFAULT_S3_TIMEOUT_SECS
}

impl DatasetConfig {
    /// Parsed permission bits for `root_mode` (falls back to [`DEFAULT_ROOT_MODE`] only if
    /// unvalidated).
    #[must_use]
    pub fn root_mode_bits(&self) -> u32 {
        parse_root_mode(&self.root_mode).unwrap_or(DEFAULT_ROOT_MODE)
    }

    /// Whether the dataset is encrypted: object mode is, unless `encryption = false` (Q2-13).
    #[must_use]
    pub fn encrypted(&self) -> bool {
        self.mode == DataMode::Object && self.encryption.unwrap_or(true)
    }

    /// `gc_interval_secs` with its default; 0 means no scheduled garbage collection.
    #[must_use]
    pub fn gc_interval(&self) -> u32 {
        self.gc_interval_secs.unwrap_or(DEFAULT_GC_INTERVAL_SECS)
    }

    /// `gc_grace_secs` with its default.
    #[must_use]
    pub fn gc_grace(&self) -> u32 {
        self.gc_grace_secs.unwrap_or(DEFAULT_GC_GRACE_SECS)
    }

    /// `drain_interval_secs` with its default.
    #[must_use]
    pub fn drain_interval(&self) -> u32 {
        self.drain_interval_secs
            .unwrap_or(DEFAULT_DRAIN_INTERVAL_SECS)
    }
}

fn default_root_mode() -> String {
    "0755".to_owned()
}

/// Parses a dataset `root_mode` octal string: 3 or 4 ASCII octal digits representing permission
/// bits only (`0..=0o777`).
fn parse_root_mode(s: &str) -> Result<u32, ConfigError> {
    if !(3..=4).contains(&s.len()) || !s.bytes().all(|b| matches!(b, b'0'..=b'7')) {
        return Err(ConfigError::new(format!(
            "root_mode \"{s}\" must be 3 or 4 octal digits (e.g. \"0755\")"
        )));
    }
    let bits = u32::from_str_radix(s, 8).map_err(|_| {
        ConfigError::new(format!(
            "root_mode \"{s}\" must be 3 or 4 octal digits (e.g. \"0755\")"
        ))
    })?;
    if bits > 0o777 {
        return Err(ConfigError::new(format!(
            "root_mode \"{s}\" may set permission bits only (0000 to 0777)"
        )));
    }
    Ok(bits)
}

/// An `[[export]]` table: a directory of a dataset offered to NFS clients (R-MB2-13).
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
#[non_exhaustive]
pub struct ExportConfig {
    /// Export name (same syntax as zone names; unique). Clients mount `/<name>`.
    pub name: String,
    /// The `[[dataset]]` the export lives in.
    pub dataset: String,
    /// Export root inside the dataset: absolute, normalised (default `/`, the dataset root).
    #[serde(default = "default_export_path")]
    pub path: String,
    /// Zones whose peers may see and mount the export; each must be a trusted zone.
    pub zones: Vec<String>,
    /// Map uid 0 and gid 0 of AUTH_SYS callers to `anon_uid` and `anon_gid` (default `true`).
    #[serde(default = "default_root_squash")]
    pub root_squash: bool,
    /// Map every caller to `anon_uid` and `anon_gid` (default `false`).
    #[serde(default)]
    pub all_squash: bool,
    /// Serve only clients that use a source port below 1024 (default `true`), which an ordinary
    /// user of a client machine cannot do.
    #[serde(default = "default_require_reserved_port")]
    pub require_reserved_port: bool,
    /// Identity of squashed and AUTH_NULL callers (default 65534).
    #[serde(default = "default_anon_id")]
    pub anon_uid: u32,
    /// Group of squashed and AUTH_NULL callers (default 65534).
    #[serde(default = "default_anon_id")]
    pub anon_gid: u32,
}

fn default_export_path() -> String {
    "/".to_owned()
}

const fn default_root_squash() -> bool {
    true
}

const fn default_require_reserved_port() -> bool {
    true
}

const fn default_anon_id() -> u32 {
    DEFAULT_ANON_ID
}

/// The `[log]` table.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Deserialize)]
#[serde(deny_unknown_fields)]
#[non_exhaustive]
pub struct LogConfig {
    /// Most verbose level written.
    #[serde(default)]
    pub level: LogLevel,
    /// Output format on standard error.
    #[serde(default)]
    pub format: LogFormat,
}

/// Log verbosity.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum LogLevel {
    /// Errors only.
    Error,
    /// Errors and warnings.
    Warn,
    /// Normal operation (default).
    #[default]
    Info,
    /// Diagnostics.
    Debug,
    /// Everything.
    Trace,
}

/// Log output format.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum LogFormat {
    /// Human-readable lines (default).
    #[default]
    Text,
    /// One JSON object per line.
    Json,
}

/// Why a config file was rejected, with its position when known (1-based).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ConfigError {
    message: String,
    line: Option<usize>,
    column: Option<usize>,
}

impl ConfigError {
    fn new(message: impl Into<String>) -> Self {
        Self {
            message: message.into(),
            line: None,
            column: None,
        }
    }

    fn at(text: &str, offset: usize, message: impl Into<String>) -> Self {
        let (line, column) = line_col(text, offset);
        Self {
            message: message.into(),
            line: Some(line),
            column: Some(column),
        }
    }

    /// The reason, without the position.
    #[must_use]
    pub fn message(&self) -> &str {
        &self.message
    }

    /// 1-based line of the problem, when known.
    #[must_use]
    pub const fn line(&self) -> Option<usize> {
        self.line
    }

    /// 1-based column (in characters) of the problem, when known.
    #[must_use]
    pub const fn column(&self) -> Option<usize> {
        self.column
    }
}

impl fmt::Display for ConfigError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match (self.line, self.column) {
            (Some(l), Some(c)) => write!(f, "line {l}, column {c}: {}", self.message),
            _ => f.write_str(&self.message),
        }
    }
}

impl std::error::Error for ConfigError {}

impl From<ConfigError> for Error {
    fn from(e: ConfigError) -> Self {
        Self::new(ErrorKind::InvalidConfig, e.to_string()).with_source(e)
    }
}

/// 1-based (line, column in characters) of byte `offset`; offsets past the end or inside a
/// character are clamped to the preceding character boundary.
fn line_col(text: &str, offset: usize) -> (usize, usize) {
    let mut line = 1;
    let mut column = 1;
    for (i, ch) in text.char_indices() {
        if i.saturating_add(ch.len_utf8()) > offset {
            break;
        }
        if ch == '\n' {
            line += 1;
            column = 1;
        } else {
            column += 1;
        }
    }
    (line, column)
}

fn from_toml_error(text: &str, err: &toml::de::Error) -> ConfigError {
    match err.span() {
        Some(Range { start, .. }) => ConfigError::at(text, start, err.message()),
        None => ConfigError::new(err.message()),
    }
}

/// Schema 1: `config_version` and `[log]` only. Its keys are a subset of schema 2.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ConfigV1 {
    config_version: u32,
    #[serde(default)]
    log: LogConfig,
}

/// The schema-2 tables, detected in a file that declares schema 1.
#[derive(Deserialize)]
struct V2Tables {
    admin: Option<toml::Value>,
    zone: Option<toml::Value>,
    listener: Option<toml::Value>,
    dataset: Option<toml::Value>,
    export: Option<toml::Value>,
    key_holder: Option<toml::Value>,
    s3: Option<toml::Value>,
    neronet: Option<toml::Value>,
    spaces: Option<toml::Value>,
    audit: Option<toml::Value>,
}

/// Only `config_version`, read leniently so a newer file gets the upgrade message.
#[derive(Deserialize)]
struct VersionProbe {
    config_version: Option<toml::Spanned<i64>>,
}

impl Config {
    /// Decodes a config file's raw bytes.
    ///
    /// # Errors
    ///
    /// A [`ConfigError`] when the input is too large, not UTF-8, not TOML, has an unknown key or
    /// a wrong value, declares an unsupported `config_version`, or breaks a rule of
    /// [`Config::validate`].
    pub fn from_toml_bytes(bytes: &[u8]) -> Result<Self, ConfigError> {
        check_size(bytes.len())?;
        let text = std::str::from_utf8(bytes).map_err(|e| {
            let valid = bytes.get(..e.valid_up_to()).unwrap_or_default();
            // `valid` is UTF-8 by construction; fall back to no position if not.
            match std::str::from_utf8(valid) {
                Ok(prefix) => ConfigError::at(prefix, prefix.len(), "file is not valid UTF-8"),
                Err(_) => ConfigError::new("file is not valid UTF-8"),
            }
        })?;
        Self::from_toml_str(text)
    }

    /// Decodes config text.
    ///
    /// # Errors
    ///
    /// As [`Config::from_toml_bytes`].
    pub fn from_toml_str(text: &str) -> Result<Self, ConfigError> {
        check_size(text.len())?;
        let probe: VersionProbe = toml::from_str(text).map_err(|e| from_toml_error(text, &e))?;
        let Some(version) = probe.config_version else {
            return Err(ConfigError::new(format!(
                "missing required top-level key `config_version` (it must come before the first [table]; this binary reads versions {MIN_CONFIG_VERSION} to {CONFIG_VERSION})"
            )));
        };
        let at = version.span().start;
        let v = *version.get_ref();
        if v > i64::from(CONFIG_VERSION) {
            return Err(ConfigError::at(
                text,
                at,
                format!(
                    "config_version {v} is newer than this binary supports ({CONFIG_VERSION}); upgrade nerofs-server"
                ),
            ));
        }
        if v < i64::from(MIN_CONFIG_VERSION) {
            return Err(ConfigError::at(
                text,
                at,
                format!(
                    "config_version {v} is not valid; this binary reads versions {MIN_CONFIG_VERSION} to {CONFIG_VERSION}"
                ),
            ));
        }
        let config = if v == i64::from(MIN_CONFIG_VERSION) {
            Self::decode_v1(text, at)?
        } else {
            toml::from_str(text).map_err(|e| from_toml_error(text, &e))?
        };
        config.validate()?;
        Ok(config)
    }

    fn decode_v1(text: &str, at: usize) -> Result<Self, ConfigError> {
        match toml::from_str::<ConfigV1>(text) {
            Ok(v1) => Ok(Self {
                config_version: v1.config_version,
                log: v1.log,
                ..Self::default()
            }),
            Err(e) => {
                // A schema-2 table in a schema-1 file is a missing version bump, not a typo.
                if let Ok(t) = toml::from_str::<V2Tables>(text)
                    && (t.admin.is_some()
                        || t.zone.is_some()
                        || t.listener.is_some()
                        || t.dataset.is_some()
                        || t.export.is_some()
                        || t.key_holder.is_some()
                        || t.s3.is_some()
                        || t.neronet.is_some()
                        || t.spaces.is_some()
                        || t.audit.is_some())
                {
                    return Err(ConfigError::at(
                        text,
                        at,
                        "[admin], [[zone]], [[listener]], [[dataset]], [[export]], [[key_holder]], [[s3]], [neronet], [spaces] and [audit] need config_version = 2",
                    ));
                }
                Err(from_toml_error(text, &e))
            }
        }
    }

    /// Checks the rules that span tables (ADR-0008, WP-MB1 ruling R-MB1-3). The decoder runs it;
    /// a caller that builds or edits a `Config` in memory runs it again before using the value.
    ///
    /// # Errors
    ///
    /// A [`ConfigError`] (without a position) naming the table, the item and the rule: a bad or
    /// duplicate name; a listener without zones or naming an unknown zone; an NFS listener bound to
    /// a zone that is not trusted; the same network in two zones; two listeners on one address and
    /// port; a metrics listener on a non-loopback address without `allow_remote` or on a wildcard
    /// address; a trusted zone containing a `/0` prefix; a limit of zero; dataset directories that
    /// are relative, shared or nested; an export with a bad name, path or unknown dataset or zone,
    /// or in a zone that is not trusted; a `[neronet]` zone that does not exist or shares a
    /// listener with another zone, or a person with no id, an id used twice, or root's ids.
    pub fn validate(&self) -> Result<(), ConfigError> {
        validate_admin(self.admin.as_ref())?;
        validate_zones(&self.zones)?;
        validate_listeners(&self.listeners, &self.zones, &self.datasets)?;
        validate_datasets(&self.datasets)?;
        validate_key_holders(&self.key_holders, &self.datasets)?;
        validate_s3(&self.s3, &self.datasets)?;
        validate_storage_options(self)?;
        validate_scrub(self)?;
        validate_many_changes(&self.datasets)?;
        validate_default_limits(self)?;
        validate_exports(&self.exports, &self.zones, &self.datasets)?;
        validate_spaces(self)?;
        validate_audit(self)?;
        validate_versions(self)?;
        match &self.neronet {
            Some(n) => validate_neronet(n, &self.zones, &self.listeners),
            None => Ok(()),
        }
    }
}

/// Longest path that fits in a Unix socket address (108 bytes with the final zero).
const MAX_SOCKET_PATH_BYTES: usize = 107;

fn validate_admin(admin: Option<&AdminConfig>) -> Result<(), ConfigError> {
    let Some(admin) = admin else {
        return Ok(());
    };
    validate_socket("[admin] socket", &admin.socket)?;
    let Some(view) = &admin.view_socket else {
        return Ok(());
    };
    validate_socket("[admin] view_socket", view)?;
    // The directory of the view is open to a group, and that of the other socket must not be.
    if view.parent() == admin.socket.parent() {
        return Err(ConfigError::new(
            "[admin] view_socket must be in another directory than socket",
        ));
    }
    Ok(())
}

fn validate_socket(key: &str, socket: &std::path::Path) -> Result<(), ConfigError> {
    let problem = if !socket.is_absolute() {
        "must be an absolute path"
    } else if socket
        .components()
        .any(|c| c == std::path::Component::ParentDir)
    {
        "must not contain `..`"
    } else if socket.file_name().is_none() {
        "must name a file"
    } else if socket.as_os_str().len() > MAX_SOCKET_PATH_BYTES {
        "is longer than the 107 bytes that a socket path may have"
    } else {
        return Ok(());
    };
    Err(ConfigError::new(format!("{key} {problem}")))
}

fn check_size(len: usize) -> Result<(), ConfigError> {
    if len > MAX_CONFIG_BYTES {
        return Err(ConfigError::new(format!(
            "config is {len} bytes; the limit is {MAX_CONFIG_BYTES}"
        )));
    }
    Ok(())
}

/// `[a-z][a-z0-9_-]{0,31}`.
fn valid_name(name: &str) -> bool {
    let b = name.as_bytes();
    b.len() <= MAX_NAME_LEN
        && b.first().is_some_and(u8::is_ascii_lowercase)
        && b.iter()
            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || *c == b'_' || *c == b'-')
}

fn check_name(table: &str, name: &str) -> Result<(), ConfigError> {
    if !valid_name(name) {
        return Err(ConfigError::new(format!(
            "[[{table}]] name {name:?} is not valid (use 1 to {MAX_NAME_LEN} characters of [a-z0-9_-], starting with a letter)"
        )));
    }
    Ok(())
}

fn check_count(table: &str, count: usize, max: usize) -> Result<(), ConfigError> {
    if count > max {
        return Err(ConfigError::new(format!(
            "{count} [[{table}]] tables; the limit is {max}"
        )));
    }
    Ok(())
}

/// The link-local range `cidr` overlaps, if any (IPv6 `fe80::/10`, IPv4 `169.254.0.0/16`).
fn link_local_overlap(cidr: &Cidr) -> Option<&'static str> {
    ["fe80::/10", "169.254.0.0/16"].into_iter().find(|text| {
        Cidr::parse(text).is_ok_and(|ll| cidr.contains(ll.addr()) || ll.contains(cidr.addr()))
    })
}

fn validate_zones(zones: &[ZoneConfig]) -> Result<(), ConfigError> {
    check_count("zone", zones.len(), MAX_ZONES)?;
    let mut seen = BTreeSet::new();
    // (family is v4, network address, prefix length) -> the zone that owns it.
    let mut owner: BTreeMap<(bool, IpAddr, u8), &str> = BTreeMap::new();
    let mut trusted: BTreeMap<(bool, IpAddr, u8), &Cidr> = BTreeMap::new();
    for zone in zones {
        check_name("zone", &zone.name)?;
        if zone.name == UNKNOWN_ZONE {
            return Err(ConfigError::new(format!(
                "[[zone]] name \"{UNKNOWN_ZONE}\" is reserved for peers no rule matches"
            )));
        }
        if !seen.insert(zone.name.as_str()) {
            return Err(ConfigError::new(format!(
                "[[zone]] name \"{}\" is used twice",
                zone.name
            )));
        }
        if zone.cidrs.is_empty() || zone.cidrs.len() > MAX_CIDRS_PER_ZONE {
            return Err(ConfigError::new(format!(
                "zone \"{}\": cidrs must list 1 to {MAX_CIDRS_PER_ZONE} prefixes (it lists {})",
                zone.name,
                zone.cidrs.len()
            )));
        }
        for cidr in &zone.cidrs {
            if zone.trusted && cidr.prefix_len() == 0 {
                return Err(ConfigError::new(format!(
                    "zone \"{}\": a trusted zone may not contain {cidr} (that is every address; trust a specific network instead)",
                    zone.name
                )));
            }
            if zone.trusted
                && let Some(link_local) = link_local_overlap(cidr)
            {
                return Err(ConfigError::new(format!(
                    "zone \"{}\": a trusted zone may not contain {cidr}, which overlaps the link-local range {link_local} (link-local addresses are self-assigned and the interface is not part of the match, so any on-link host could join; use a routed network)",
                    zone.name
                )));
            }
            let key = (cidr.is_ipv4(), cidr.addr(), cidr.prefix_len());
            if let Some(other) = owner.insert(key, zone.name.as_str())
                && other != zone.name
            {
                return Err(ConfigError::new(format!(
                    "zones \"{other}\" and \"{}\" both list {cidr}; equal prefixes of different zones are ambiguous",
                    zone.name
                )));
            }
            if zone.trusted {
                trusted.insert(key, cidr);
            }
        }
    }
    // The check for /0 above, for the same thing written as several prefixes. A prefix sorts right
    // before those inside it, and two prefixes never overlap in part.
    for v4 in [true, false] {
        let (mut last, mut sum) = (None::<&Cidr>, 0u128);
        for (_, cidr) in trusted.iter().filter(|(key, _)| key.0 == v4) {
            if last.is_some_and(|l| l.contains(cidr.addr())) {
                continue;
            }
            last = Some(cidr);
            let bits = if v4 { 32 } else { 128 };
            let size = 1u128.checked_shl(bits - u32::from(cidr.prefix_len()));
            sum = sum.saturating_add(size.unwrap_or(u128::MAX));
        }
        if sum >= 1 << if v4 { 31 } else { 127 } {
            return Err(ConfigError::new(format!(
                "the trusted zones together contain half of all {} addresses or more; trust specific networks instead",
                if v4 { "IPv4" } else { "IPv6" }
            )));
        }
    }
    Ok(())
}

fn validate_listeners(
    listeners: &[ListenerConfig],
    zones: &[ZoneConfig],
    datasets: &[DatasetConfig],
) -> Result<(), ConfigError> {
    check_count("listener", listeners.len(), MAX_LISTENERS)?;
    let mut names = BTreeSet::new();
    let mut sockets: Vec<&ListenerConfig> = Vec::new();
    for l in listeners {
        check_name("listener", &l.name)?;
        if !names.insert(l.name.as_str()) {
            return Err(ConfigError::new(format!(
                "[[listener]] name \"{}\" is used twice",
                l.name
            )));
        }
        if l.zones.is_empty() {
            return Err(ConfigError::new(format!(
                "listener \"{}\" has no zones: a listener with no bound zone does not start (ADR-0008)",
                l.name
            )));
        }
        if l.zones.len() > MAX_ZONES_PER_LISTENER {
            return Err(ConfigError::new(format!(
                "listener \"{}\" binds {} zones; the limit is {MAX_ZONES_PER_LISTENER}",
                l.name,
                l.zones.len()
            )));
        }
        for zone_name in &l.zones {
            let Some(zone) = zones.iter().find(|z| &z.name == zone_name) else {
                return Err(ConfigError::new(format!(
                    "listener \"{}\" binds unknown zone \"{zone_name}\" (define it with [[zone]])",
                    l.name
                )));
            };
            if l.protocol.requires_trusted_zone() && !zone.trusted {
                return Err(ConfigError::new(format!(
                    "listener \"{}\" ({}) is bound to zone \"{zone_name}\", which is not marked trusted: {} listeners are allowed only in trusted zones (ADR-0008)",
                    l.name, l.protocol, l.protocol
                )));
            }
        }
        check_metrics_address(l)?;
        check_listener_tls(l, datasets)?;
        if l.max_connections == 0 || l.max_connections_per_peer == 0 {
            return Err(ConfigError::new(format!(
                "listener \"{}\": max_connections and max_connections_per_peer must be at least 1",
                l.name
            )));
        }
        if l.max_connections > MAX_CONNECTIONS_LIMIT {
            return Err(ConfigError::new(format!(
                "listener \"{}\": max_connections must be at most {MAX_CONNECTIONS_LIMIT}",
                l.name
            )));
        }
        if l.max_connections_per_peer > l.max_connections {
            return Err(ConfigError::new(format!(
                "listener \"{}\": max_connections_per_peer ({}) is larger than max_connections ({})",
                l.name, l.max_connections_per_peer, l.max_connections
            )));
        }
        if l.pre_auth_idle_timeout_secs == 0
            || l.pre_auth_idle_timeout_secs > MAX_PRE_AUTH_IDLE_TIMEOUT_SECS
        {
            return Err(ConfigError::new(format!(
                "listener \"{}\": pre_auth_idle_timeout_secs must be 1 to {MAX_PRE_AUTH_IDLE_TIMEOUT_SECS}",
                l.name
            )));
        }
        if l.port != 0 {
            if let Some(other) = sockets
                .iter()
                .find(|o| o.port == l.port && same_socket(o.address, l.address))
            {
                return Err(ConfigError::new(format!(
                    "listener \"{}\": {}:{} is already used by another listener, \"{}\" on {}",
                    l.name, l.address, l.port, other.name, other.address
                )));
            }
            sockets.push(l);
        }
    }
    Ok(())
}

/// The `metrics` protocol is plain HTTP without authentication: loopback by default, a named
/// address (never a wildcard) when the listener opts in with `allow_remote`.
fn check_metrics_address(l: &ListenerConfig) -> Result<(), ConfigError> {
    if l.protocol != Protocol::Metrics {
        if l.allow_remote {
            return Err(ConfigError::new(format!(
                "listener \"{}\": allow_remote is only for the metrics protocol",
                l.name
            )));
        }
        return Ok(());
    }
    let address = canonical(l.address);
    if address.is_unspecified() {
        return Err(ConfigError::new(format!(
            "listener \"{}\": a metrics listener may not bind every address ({}); name one address",
            l.name, l.address
        )));
    }
    if !address.is_loopback() && !l.allow_remote {
        return Err(ConfigError::new(format!(
            "listener \"{}\": a metrics listener binds a loopback address (127.0.0.1 or ::1) unless allow_remote = true, because it is unencrypted and has no login; it has {}",
            l.name, l.address
        )));
    }
    Ok(())
}

/// Whether `a` and `b` are the same directory or one is inside the other (lexical, by component).
fn overlaps(a: &Path, b: &Path) -> bool {
    a.starts_with(b) || b.starts_with(a)
}

/// Whether the system refuses to listen on both addresses with one port: equal ones, or one of them is
/// every address of the family. `::` with an IPv4 address is not refused here, because it depends on a
/// system setting (`net.ipv6.bindv6only`).
fn same_socket(a: IpAddr, b: IpAddr) -> bool {
    let (a, b) = (canonical(a), canonical(b));
    a == b || (a.is_ipv4() == b.is_ipv4() && (a.is_unspecified() || b.is_unspecified()))
}

fn validate_datasets(datasets: &[DatasetConfig]) -> Result<(), ConfigError> {
    check_count("dataset", datasets.len(), MAX_DATASETS)?;
    let mut names = BTreeSet::new();
    let mut dirs: Vec<(String, &Path)> = Vec::new();
    for d in datasets {
        check_name("dataset", &d.name)?;
        if !names.insert(d.name.as_str()) {
            return Err(ConfigError::new(format!(
                "[[dataset]] name \"{}\" is used twice",
                d.name
            )));
        }
        for (key, dir) in [
            ("journal_dir", &d.journal_dir),
            ("metadata_dir", &d.metadata_dir),
            ("data_dir", &d.data_dir),
        ] {
            if !dir.is_absolute() {
                return Err(ConfigError::new(format!(
                    "dataset \"{}\": {key} must be an absolute path",
                    d.name
                )));
            }
            if dir
                .components()
                .any(|c| c == std::path::Component::ParentDir)
            {
                return Err(ConfigError::new(format!(
                    "dataset \"{}\": {key} must not contain `..`",
                    d.name
                )));
            }
            let label = format!("dataset \"{}\" {key}", d.name);
            if let Some((other, _)) = dirs.iter().find(|(_, p)| overlaps(p, dir)) {
                return Err(ConfigError::new(format!(
                    "{label} is the same as or inside {other} (journal, metadata and data directories must be separate)"
                )));
            }
            dirs.push((label, dir));
        }
        if d.root_uid == u32::MAX || d.root_gid == u32::MAX {
            return Err(ConfigError::new(format!(
                "dataset \"{}\": root_uid and root_gid must not be 4294967295 (it means \"no id\")",
                d.name
            )));
        }
        parse_root_mode(&d.root_mode)
            .map_err(|e| ConfigError::new(format!("dataset \"{}\": {}", d.name, e.message())))?;
    }
    Ok(())
}

/// A path to a secret or to key material: absolute, without `..`, and outside every dataset
/// directory (a key stored with the data it protects protects nothing).
fn check_secret_path(
    owner: &str,
    key: &str,
    path: &Path,
    datasets: &[DatasetConfig],
) -> Result<(), ConfigError> {
    if !path.is_absolute()
        || path
            .components()
            .any(|c| c == std::path::Component::ParentDir)
    {
        return Err(ConfigError::new(format!(
            "{owner}: {key} must be an absolute path without `..`"
        )));
    }
    for d in datasets {
        for dir in [&d.journal_dir, &d.metadata_dir, &d.data_dir] {
            if overlaps(path, dir) {
                return Err(ConfigError::new(format!(
                    "{owner}: {key} must be outside the directories of dataset \"{}\"",
                    d.name
                )));
            }
        }
    }
    Ok(())
}

fn check_listener_tls(l: &ListenerConfig, datasets: &[DatasetConfig]) -> Result<(), ConfigError> {
    let Some(tls) = &l.tls else {
        return Ok(());
    };
    let owner = format!("listener \"{}\"", l.name);
    if l.protocol != Protocol::Nfs {
        return Err(ConfigError::new(format!(
            "{owner}: tls is only for the nfs protocol"
        )));
    }
    if tls.client_ca_file.is_some() && !tls.required {
        return Err(ConfigError::new(format!(
            "{owner}: client_ca_file needs required = true: otherwise a client without a certificate just leaves TLS out"
        )));
    }
    check_secret_path(&owner, "tls.cert_file", &tls.cert_file, datasets)?;
    check_secret_path(&owner, "tls.key_file", &tls.key_file, datasets)?;
    if let Some(ca) = &tls.client_ca_file {
        check_secret_path(&owner, "tls.client_ca_file", ca, datasets)?;
    }
    Ok(())
}

/// A server URL: `https://host[:port]`, or `http://` with the lab switch, and never user
/// information (this file must not hold a secret). The message does not repeat the URL.
fn check_url(owner: &str, key: &str, url: &str, insecure: bool) -> Result<(), ConfigError> {
    let fail = |why: &str| Err(ConfigError::new(format!("{owner}: {key} {why}")));
    let rest = match (url.strip_prefix("https://"), url.strip_prefix("http://")) {
        (Some(rest), _) => rest,
        (None, Some(rest)) if insecure => rest,
        (None, Some(_)) => {
            return fail(
                "uses http://; use https:// (allow_insecure_http_lab = true is for a lab)",
            );
        }
        (None, None) => return fail("must start with https://"),
    };
    let authority = rest.split('/').next().unwrap_or_default();
    if authority.is_empty() {
        return fail("has no host");
    }
    if url.contains('@') {
        return fail("must not contain user information; credentials go in their own file");
    }
    if url.contains(['?', '#']) || url.bytes().any(|b| b <= b' ' || b == 0x7f) {
        return fail("must not contain a query, a fragment or white space");
    }
    Ok(())
}

fn validate_key_holders(
    holders: &[KeyHolderConfig],
    datasets: &[DatasetConfig],
) -> Result<(), ConfigError> {
    check_count("key_holder", holders.len(), MAX_KEY_HOLDERS)?;
    let mut names = BTreeSet::new();
    let mut dirs: Vec<(&str, &Path)> = Vec::new();
    let mut places: Vec<(&str, &Path)> = Vec::new();
    for h in holders {
        check_name("key_holder", &h.name)?;
        if !names.insert(h.name.as_str()) {
            return Err(ConfigError::new(format!(
                "[[key_holder]] name \"{}\" is used twice",
                h.name
            )));
        }
        let owner = format!("key_holder \"{}\"", h.name);
        match h.backend()? {
            KeyHolderBackend::LocalFile {
                dir,
                kek_file,
                copy_dir,
            } => {
                check_secret_path(&owner, "dir", dir, datasets)?;
                check_secret_path(&owner, "kek_file", kek_file, datasets)?;
                if kek_file.starts_with(dir) {
                    return Err(ConfigError::new(format!(
                        "{owner}: kek_file must not be inside dir (a copy of dir would carry the key that opens it)"
                    )));
                }
                if let Some((other, _)) = dirs.iter().find(|(_, d)| *d == dir) {
                    return Err(ConfigError::new(format!(
                        "{owner}: dir is already used by key_holder \"{other}\""
                    )));
                }
                dirs.push((&h.name, dir));
                if let Some(copies) = copy_dir {
                    check_secret_path(&owner, "copy_dir", copies, datasets)?;
                    if overlaps(copies, dir) || overlaps(copies, kek_file) {
                        return Err(ConfigError::new(format!(
                            "{owner}: copy_dir must be away from dir and kek_file"
                        )));
                    }
                    if let Some((other, _)) = places.iter().find(|(_, d)| overlaps(d, copies)) {
                        return Err(ConfigError::new(format!(
                            "{owner}: copy_dir is already used by key_holder \"{other}\""
                        )));
                    }
                    places.push((&h.name, copies));
                }
            }
            KeyHolderBackend::OpenBao {
                url,
                token_file,
                ca_file,
                allow_insecure_http_lab,
                ..
            } => {
                check_url(&owner, "url", url, allow_insecure_http_lab)?;
                check_secret_path(&owner, "token_file", token_file, datasets)?;
                if let Some(ca) = ca_file {
                    check_secret_path(&owner, "ca_file", ca, datasets)?;
                }
            }
        }
    }
    Ok(())
}

fn validate_s3(remotes: &[S3RemoteConfig], datasets: &[DatasetConfig]) -> Result<(), ConfigError> {
    check_count("s3", remotes.len(), MAX_S3_REMOTES)?;
    let mut names = BTreeSet::new();
    for r in remotes {
        check_name("s3", &r.name)?;
        if !names.insert(r.name.as_str()) {
            return Err(ConfigError::new(format!(
                "[[s3]] name \"{}\" is used twice",
                r.name
            )));
        }
        let owner = format!("s3 \"{}\"", r.name);
        check_url(&owner, "endpoint", &r.endpoint, r.allow_insecure_http_lab)?;
        check_secret_path(&owner, "credentials_file", &r.credentials_file, datasets)?;
        if r.ca_file.as_ref().is_some_and(|p| !p.is_absolute()) {
            return Err(ConfigError::new(format!(
                "{owner}: ca_file must be absolute"
            )));
        }
        if r.bucket.is_empty() || r.region.is_empty() {
            return Err(ConfigError::new(format!(
                "{owner}: bucket and region must not be empty"
            )));
        }
        if !(1..=3600).contains(&r.request_timeout_secs) {
            return Err(ConfigError::new(format!(
                "{owner}: request_timeout_secs must be 1 to 3600"
            )));
        }
    }
    Ok(())
}

/// Rules of each `[dataset.scrub]`.
fn validate_scrub(config: &Config) -> Result<(), ConfigError> {
    for d in &config.datasets {
        let fail = |why: String| {
            Err(ConfigError::new(format!(
                "dataset \"{}\": scrub: {why}",
                d.name
            )))
        };
        let s = &d.scrub;
        for (key, set) in [
            ("remote_interval_days", s.remote_interval_days.is_some()),
            (
                "remote_full_interval_days",
                s.remote_full_interval_days.is_some(),
            ),
        ] {
            if set && d.s3.is_none() {
                return fail(format!("{key} needs s3"));
            }
        }
        for (key, value, min, max) in [
            ("interval_days", s.interval_days, 1, MAX_SCRUB_INTERVAL_DAYS),
            (
                "max_mib_per_second",
                s.max_mib_per_second,
                1,
                MAX_SCRUB_MIB_PER_SECOND,
            ),
            (
                "remote_interval_days",
                s.remote_interval(),
                0,
                MAX_SCRUB_INTERVAL_DAYS,
            ),
            (
                "remote_full_interval_days",
                s.remote_full_interval(),
                0,
                MAX_SCRUB_INTERVAL_DAYS,
            ),
        ] {
            if !(min..=max).contains(&value) {
                return fail(format!("{key} must be {min} to {max}"));
            }
        }
    }
    Ok(())
}

/// Rules of `[dataset.many_changes]`.
fn validate_many_changes(datasets: &[DatasetConfig]) -> Result<(), ConfigError> {
    for d in datasets {
        let Some(m) = &d.many_changes else { continue };
        let fail = |why: String| {
            Err(ConfigError::new(format!(
                "dataset \"{}\" [dataset.many_changes]: {why}",
                d.name
            )))
        };
        for (key, value) in [("files", m.files), ("files_a_day", m.files_a_day)] {
            if !MANY_CHANGES_RANGE.contains(&value) {
                return fail(format!(
                    "{key} must be {} to {}. To count nothing, remove the table",
                    MANY_CHANGES_RANGE.start(),
                    MANY_CHANGES_RANGE.end()
                ));
            }
        }
        if m.files_a_day < m.files {
            return fail(format!(
                "files_a_day is {} and must not be below files, which is {}",
                m.files_a_day, m.files
            ));
        }
    }
    Ok(())
}

/// Rules of `[dataset.default_limits]`.
fn validate_default_limits(config: &Config) -> Result<(), ConfigError> {
    for d in &config.datasets {
        let Some(limits) = &d.default_limits else {
            continue;
        };
        let fail = |why: String| {
            Err(ConfigError::new(format!(
                "dataset \"{}\" [dataset.default_limits]: {why}",
                d.name
            )))
        };
        let holds_spaces = |s: &SpacesConfig| s.dataset == d.name;
        if config.spaces.as_ref().is_some_and(holds_spaces) {
            return fail(
                "this dataset holds the spaces of [spaces], and each has a limit already. Remove the table"
                    .to_owned(),
            );
        }
        match (limits.space_gib, limits.files) {
            (None, None) => {
                return fail("give space_gib, files or both, or remove the table".to_owned());
            }
            (Some(n), _) if !(1..=MAX_LOCAL_CAPACITY_GIB).contains(&n) => {
                return fail(format!("space_gib must be 1 to {MAX_LOCAL_CAPACITY_GIB}"));
            }
            (_, Some(0)) => {
                return fail("files must be 1 or more".to_owned());
            }
            _ => {}
        }
    }
    Ok(())
}

/// Rules of the storage keys of each `[[dataset]]`: which need object mode, and references.
fn validate_storage_options(config: &Config) -> Result<(), ConfigError> {
    for d in &config.datasets {
        let fail = |why: String| Err(ConfigError::new(format!("dataset \"{}\": {why}", d.name)));
        if d.mode == DataMode::Native {
            for (key, set) in [
                ("encryption", d.encryption == Some(true)),
                ("key_holder", d.key_holder.is_some()),
                ("s3", d.s3.is_some()),
                ("allow_unencrypted_s3", d.allow_unencrypted_s3),
                ("local_capacity_gib", d.local_capacity_gib.is_some()),
                ("chunking", d.chunking.is_some()),
                ("gc_interval_secs", d.gc_interval_secs.is_some()),
                ("gc_grace_secs", d.gc_grace_secs.is_some()),
                ("drain_interval_secs", d.drain_interval_secs.is_some()),
                ("[dataset.snapshots]", d.snapshots.is_some()),
            ] {
                if set {
                    return fail(format!("{key} needs mode = \"object\""));
                }
            }
            continue;
        }
        match d.local_capacity_gib {
            None => {
                return fail(
                    "object mode needs local_capacity_gib, the most local space for file data"
                        .to_owned(),
                );
            }
            Some(n) if !(1..=MAX_LOCAL_CAPACITY_GIB).contains(&n) => {
                return fail(format!(
                    "local_capacity_gib must be 1 to {MAX_LOCAL_CAPACITY_GIB}"
                ));
            }
            Some(_) => {}
        }
        match (&d.key_holder, d.encrypted()) {
            (None, true) => {
                return fail(
                    "object mode is encrypted by default and needs key_holder (or encryption = false, which cannot be changed later)"
                        .to_owned(),
                );
            }
            (Some(_), false) => return fail("key_holder is set but encryption = false".to_owned()),
            (Some(name), true) if !config.key_holders.iter().any(|h| &h.name == name) => {
                return fail(format!(
                    "unknown key_holder \"{name}\" (define it with [[key_holder]])"
                ));
            }
            _ => {}
        }
        match &d.s3 {
            None if d.drain_interval_secs.is_some() => {
                return fail("drain_interval_secs needs s3".to_owned());
            }
            Some(name) if !config.s3.iter().any(|r| &r.name == name) => {
                return fail(format!("unknown s3 \"{name}\" (define it with [[s3]])"));
            }
            Some(_) if !d.encrypted() && !d.allow_unencrypted_s3 => {
                return fail(
                    "s3 on a dataset with encryption = false stores readable data there; set allow_unencrypted_s3 = true to accept that"
                        .to_owned(),
                );
            }
            _ => {}
        }
        if let Some(s) = &d.snapshots {
            let keep = [s.hourly, s.daily, s.weekly, s.monthly];
            let total: u32 = keep.into_iter().map(u32::from).sum();
            if !(1..=MAX_SCHEDULED_SNAPSHOTS).contains(&total) {
                return fail(format!(
                    "[dataset.snapshots] keeps {total} snapshots; hourly, daily, weekly and monthly together must be 1 to \
                     {MAX_SCHEDULED_SNAPSHOTS}. To take none, remove the table"
                ));
            }
        }
        for (key, value, min) in [
            ("gc_interval_secs", d.gc_interval(), 0),
            ("gc_grace_secs", d.gc_grace(), 0),
            ("drain_interval_secs", d.drain_interval(), 1),
        ] {
            if !(min..=MAX_MAINTENANCE_SECS).contains(&value) {
                return fail(format!("{key} must be {min} to {MAX_MAINTENANCE_SECS}"));
            }
        }
    }
    Ok(())
}

/// Whether `path` is a normalised export path (R-MB2-13).
fn export_path_error(path: &str) -> Option<&'static str> {
    if !path.starts_with('/') {
        return Some("must start with /");
    }
    if path.len() > MAX_EXPORT_PATH_BYTES {
        return Some("is too long");
    }
    if path == "/" {
        return None;
    }
    if path.ends_with('/') {
        return Some("must not end with /");
    }
    for part in path.split('/').skip(1) {
        if part.is_empty() {
            return Some("has an empty component");
        }
        if part == "." || part == ".." {
            return Some("must not contain . or .. components");
        }
        if part.contains('\0') {
            return Some("must not contain NUL");
        }
        if part.len() > MAX_EXPORT_COMPONENT_BYTES {
            return Some("has a component longer than 255 bytes");
        }
    }
    None
}

fn validate_exports(
    exports: &[ExportConfig],
    zones: &[ZoneConfig],
    datasets: &[DatasetConfig],
) -> Result<(), ConfigError> {
    check_count("export", exports.len(), MAX_EXPORTS)?;
    let mut names = BTreeSet::new();
    for e in exports {
        check_name("export", &e.name)?;
        if !names.insert(e.name.as_str()) {
            return Err(ConfigError::new(format!(
                "[[export]] name \"{}\" is used twice",
                e.name
            )));
        }
        if !datasets.iter().any(|d| d.name == e.dataset) {
            return Err(ConfigError::new(format!(
                "export \"{}\" names unknown dataset \"{}\" (define it with [[dataset]])",
                e.name, e.dataset
            )));
        }
        if e.anon_uid == 0 || e.anon_gid == 0 {
            return Err(ConfigError::new(format!(
                "export \"{}\": anon_uid and anon_gid must not be 0 (the anonymous principal is never root)",
                e.name
            )));
        }
        if e.anon_uid == u32::MAX || e.anon_gid == u32::MAX {
            return Err(ConfigError::new(format!(
                "export \"{}\": anon_uid and anon_gid must not be 4294967295 (it means \"no id\")",
                e.name
            )));
        }
        if let Some(why) = export_path_error(&e.path) {
            return Err(ConfigError::new(format!(
                "export \"{}\": path {:?} {why}",
                e.name, e.path
            )));
        }
        if e.zones.is_empty() || e.zones.len() > MAX_ZONES_PER_LISTENER {
            return Err(ConfigError::new(format!(
                "export \"{}\": zones must list 1 to {MAX_ZONES_PER_LISTENER} zones (it lists {})",
                e.name,
                e.zones.len()
            )));
        }
        for zone_name in &e.zones {
            let Some(zone) = zones.iter().find(|z| &z.name == zone_name) else {
                return Err(ConfigError::new(format!(
                    "export \"{}\" names unknown zone \"{zone_name}\" (define it with [[zone]])",
                    e.name
                )));
            };
            if !zone.trusted {
                return Err(ConfigError::new(format!(
                    "export \"{}\" is offered to zone \"{zone_name}\", which is not marked trusted: exports are served with AUTH_SYS, which trusts the network (ADR-0008)",
                    e.name
                )));
            }
        }
    }
    Ok(())
}

fn validate_audit(config: &Config) -> Result<(), ConfigError> {
    let Some(audit) = &config.audit else {
        return Ok(());
    };
    let refuse = |why: String| Err(ConfigError::new(format!("[audit] {why}")));
    if audit.datasets.is_empty() {
        return refuse("datasets must name at least one dataset".to_owned());
    }
    let mut seen = BTreeSet::new();
    for name in &audit.datasets {
        if !config.datasets.iter().any(|d| d.name == *name) {
            return refuse(format!(
                "names unknown dataset \"{name}\" (define it with [[dataset]])"
            ));
        }
        if !seen.insert(name) {
            return refuse(format!("names dataset \"{name}\" twice"));
        }
    }
    if !(1..=MAX_AUDIT_DAYS).contains(&audit.keep_days) {
        return refuse(format!("keep_days must be 1 to {MAX_AUDIT_DAYS}"));
    }
    if !(MIN_AUDIT_MIB..=MAX_AUDIT_MIB).contains(&audit.max_size_mib) {
        return refuse(format!(
            "max_size_mib must be {MIN_AUDIT_MIB} to {MAX_AUDIT_MIB}"
        ));
    }
    let Some(socket) = &audit.socket else {
        return Ok(());
    };
    validate_socket("[audit] socket", socket)?;
    let Some(admin) = &config.admin else {
        return refuse("socket needs the table [admin]".to_owned());
    };
    // The directory of each socket decides who may connect.
    let others = [
        Some(&admin.socket),
        admin.view_socket.as_ref(),
        admin.versions_socket.as_ref(),
        config.spaces.as_ref().and_then(|s| s.socket.as_ref()),
    ];
    let mut others = others.into_iter().flatten();
    if others.any(|other| other.parent() == socket.parent()) {
        return refuse("socket must be in another directory than the other sockets".to_owned());
    }
    Ok(())
}

fn validate_spaces(config: &Config) -> Result<(), ConfigError> {
    let Some(spaces) = &config.spaces else {
        return Ok(());
    };
    let refuse = |why: String| Err(ConfigError::new(format!("[spaces] {why}")));
    let Some(dataset) = config.datasets.iter().find(|d| d.name == spaces.dataset) else {
        return refuse(format!(
            "names unknown dataset \"{}\" (define it with [[dataset]])",
            spaces.dataset
        ));
    };
    if dataset.root_uid != 0 || dataset.root_gid != 0 {
        return refuse(format!(
            "dataset \"{}\" must have root_uid = 0 and root_gid = 0: whoever owns the root could move a space",
            dataset.name
        ));
    }
    for e in &config.exports {
        if e.dataset == spaces.dataset {
            return refuse(format!(
                "export \"{}\" offers dataset \"{}\", which must be used for spaces only",
                e.name, e.dataset
            ));
        }
        if e.name.starts_with(SPACE_EXPORT_PREFIX) {
            return refuse(format!(
                "export \"{}\" must have another name: those that begin with {SPACE_EXPORT_PREFIX} belong to the spaces",
                e.name
            ));
        }
    }
    if spaces.zones.is_empty() || spaces.zones.len() > MAX_ZONES_PER_LISTENER {
        return refuse(format!(
            "zones must list 1 to {MAX_ZONES_PER_LISTENER} zones (it lists {})",
            spaces.zones.len()
        ));
    }
    for name in &spaces.zones {
        let Some(zone) = config.zones.iter().find(|z| z.name == *name) else {
            return refuse(format!(
                "names unknown zone \"{name}\" (define it with [[zone]])"
            ));
        };
        if !zone.trusted {
            return refuse(format!(
                "zone \"{name}\" is not marked trusted, which NFS needs"
            ));
        }
        if let Some(cidr) = zone.cidrs.iter().find(|c| !only_this_machine(c)) {
            return refuse(format!(
                "zone \"{name}\" contains {cidr}: a space may be offered to this machine only (127.0.0.0/8 or ::1/128), \
                 because whoever can mount it gets in without a password"
            ));
        }
    }
    if !(1..=MAX_SPACES).contains(&spaces.max_spaces) {
        return refuse(format!("max_spaces must be 1 to {MAX_SPACES}"));
    }
    for (key, value) in [
        ("max_space_gib", spaces.max_space_gib),
        ("max_total_gib", spaces.max_total_gib),
    ] {
        if !(1..=MAX_LOCAL_CAPACITY_GIB).contains(&value) {
            return refuse(format!("{key} must be 1 to {MAX_LOCAL_CAPACITY_GIB}"));
        }
    }
    if spaces.max_space_gib > spaces.max_total_gib {
        return refuse("max_space_gib must not be larger than max_total_gib".to_owned());
    }
    if !(MIN_SPACE_ID..=MAX_FIRST_SPACE_ID).contains(&spaces.first_id) {
        return refuse(format!(
            "first_id must be {MIN_SPACE_ID} to {MAX_FIRST_SPACE_ID}"
        ));
    }
    match (spaces.shown_uid, spaces.shown_gid) {
        (None, None) => {}
        (Some(uid), Some(gid)) if ![uid, gid].iter().any(|id| *id == 0 || *id == u32::MAX) => {}
        _ => {
            return refuse(
                "shown_uid and shown_gid belong together, and neither may be 0 or 4294967295"
                    .to_owned(),
            );
        }
    }
    let Some(socket) = &spaces.socket else {
        return Ok(());
    };
    validate_socket("[spaces] socket", socket)?;
    let admin = config.admin.as_ref().ok_or_else(|| {
        ConfigError::new("[spaces] socket needs the [admin] table with a socket of its own")
    })?;
    // The directory of each socket decides who may connect.
    for other in [Some(&admin.socket), admin.view_socket.as_ref()]
        .into_iter()
        .flatten()
    {
        if other.parent() == socket.parent() {
            return refuse("socket must be in another directory than those of [admin]".to_owned());
        }
    }
    Ok(())
}

/// Old versions belong to one person, so there must be exactly one behind each share.
fn validate_versions(config: &Config) -> Result<(), ConfigError> {
    let Some(admin) = &config.admin else {
        return Ok(());
    };
    let refuse = |why: String| Err(ConfigError::new(format!("[admin] {why}")));
    let Some(socket) = &admin.versions_socket else {
        if admin.versions_shares.is_empty() {
            return Ok(());
        }
        return refuse("versions_shares needs versions_socket".to_owned());
    };
    validate_socket("[admin] versions_socket", socket)?;
    let spaces = config.spaces.as_ref().and_then(|s| s.socket.as_ref());
    let others = [Some(&admin.socket), admin.view_socket.as_ref(), spaces];
    // The directory of each socket decides who may connect.
    if others
        .into_iter()
        .flatten()
        .any(|other| other.parent() == socket.parent())
    {
        return refuse(
            "versions_socket must be in another directory than the other sockets".to_owned(),
        );
    }
    if admin.versions_shares.is_empty() {
        return refuse("versions_socket needs versions_shares, the shares it is for".to_owned());
    }
    let mut seen = BTreeSet::new();
    for name in &admin.versions_shares {
        if !seen.insert(name) {
            return refuse(format!("versions_shares lists \"{name}\" twice"));
        }
        let export = config.exports.iter().find(|e| e.name == *name);
        if name == ALL_SPACES {
            if config.spaces.is_none() {
                return refuse(format!(
                    "versions_shares lists \"{ALL_SPACES}\", but there is no [spaces] table"
                ));
            }
            if export.is_some() {
                return refuse(format!(
                    "versions_shares lists \"{ALL_SPACES}\", which means the spaces: give the export of that name another one"
                ));
            }
            continue;
        }
        let Some(export) = export else {
            return refuse(format!(
                "versions_shares names unknown export \"{name}\" (define it with [[export]])"
            ));
        };
        if !export.all_squash {
            return refuse(format!(
                "versions_shares lists \"{name}\", which has no single person behind it: that needs all_squash = true and an anon_uid of its own"
            ));
        }
        let same = config
            .exports
            .iter()
            .find(|e| e.anon_uid == export.anon_uid && e.name != export.name);
        if let Some(other) = same {
            return refuse(format!(
                "versions_shares lists \"{name}\", but export \"{}\" has the same anon_uid {}, so it is not clear whose files they are",
                other.name, export.anon_uid
            ));
        }
    }
    Ok(())
}

/// Whether every address of `cidr` is a loopback address.
fn only_this_machine(cidr: &Cidr) -> bool {
    ["127.0.0.0/8", "::1/128"].into_iter().any(|text| {
        Cidr::parse(text)
            .is_ok_and(|own| own.contains(cidr.addr()) && cidr.prefix_len() >= own.prefix_len())
    })
}

fn validate_neronet(
    n: &NeroNetConfig,
    zones: &[ZoneConfig],
    listeners: &[ListenerConfig],
) -> Result<(), ConfigError> {
    if !zones.iter().any(|z| z.name == n.zone) {
        return Err(ConfigError::new(format!(
            "[neronet] names unknown zone \"{}\" (define it with [[zone]])",
            n.zone
        )));
    }
    if !n.socket.is_absolute() {
        return Err(ConfigError::new(
            "[neronet] socket must be an absolute path",
        ));
    }
    if n.interface.is_empty()
        || n.interface.len() > MAX_INTERFACE_BYTES
        || !n
            .interface
            .bytes()
            .all(|b| b.is_ascii_graphic() && b != b'/' && b != b':')
    {
        return Err(ConfigError::new(format!(
            "[neronet] interface {:?} is not a network interface name",
            n.interface
        )));
    }
    for l in listeners.iter().filter(|l| l.zones.contains(&n.zone)) {
        if l.zones.iter().any(|z| *z != n.zone) {
            return Err(ConfigError::new(format!(
                "listener \"{}\": the [neronet] zone \"{}\" needs a listener of its own (it accepts from the overlay interface only)",
                l.name, n.zone
            )));
        }
        if !matches!(l.protocol, Protocol::Nfs | Protocol::Rpcbind) {
            return Err(ConfigError::new(format!(
                "listener \"{}\": {} is not served in the [neronet] zone",
                l.name, l.protocol
            )));
        }
    }
    check_count("neronet.person", n.people.len(), MAX_PEOPLE)?;
    let mut ids = BTreeSet::new();
    let mut uids = BTreeSet::new();
    for p in &n.people {
        if p.id.is_empty()
            || p.id.len() > MAX_PERSON_ID_BYTES
            || !p.id.bytes().all(|b| b.is_ascii_graphic())
        {
            return Err(ConfigError::new(format!(
                "[[neronet.person]] id {:?} is not valid (use 1 to {MAX_PERSON_ID_BYTES} visible ASCII characters)",
                p.id
            )));
        }
        if !ids.insert(p.id.as_str()) {
            return Err(ConfigError::new(format!(
                "[[neronet.person]] id \"{}\" is used twice",
                p.id
            )));
        }
        if !uids.insert(p.uid) {
            return Err(ConfigError::new(format!(
                "person \"{}\": uid {} already belongs to another person",
                p.id, p.uid
            )));
        }
        if p.groups.len() > MAX_PERSON_GROUPS {
            return Err(ConfigError::new(format!(
                "person \"{}\": {} groups; the limit is {MAX_PERSON_GROUPS}",
                p.id,
                p.groups.len()
            )));
        }
        if [p.uid, p.gid]
            .iter()
            .chain(&p.groups)
            .any(|id| *id == 0 || *id == u32::MAX)
        {
            return Err(ConfigError::new(format!(
                "person \"{}\": uid, gid and groups must not be 0 (root) or 4294967295 (\"no id\")",
                p.id
            )));
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::{
        CONFIG_VERSION, Config, DEFAULT_MAX_CONNECTIONS, DEFAULT_MAX_CONNECTIONS_PER_PEER,
        DEFAULT_PRE_AUTH_IDLE_TIMEOUT_SECS, LogFormat, LogLevel, MAX_CONFIG_BYTES,
        MIN_CONFIG_VERSION, Protocol,
    };
    use crate::error::{Error, ErrorKind};

    const EXAMPLE: &str = include_str!("../../../config/nerofs.example.toml");

    #[test]
    fn spaces_rules() {
        let base = "config_version = 2\n\
            [admin]\nsocket = \"/run/a/admin.sock\"\nview_socket = \"/run/v/view.sock\"\n\
            [[zone]]\nname = \"bridge\"\ntrusted = true\ncidrs = [\"127.0.0.1/32\", \"::1/128\"]\n\
            [[dataset]]\nname = \"people\"\njournal_dir = \"/s/j\"\nmetadata_dir = \"/s/m\"\ndata_dir = \"/s/d\"\n\
            [[dataset]]\nname = \"main\"\njournal_dir = \"/m/j\"\nmetadata_dir = \"/m/m\"\ndata_dir = \"/m/d\"\n\
            [[export]]\nname = \"main\"\ndataset = \"main\"\nzones = [\"bridge\"]\n\
            [spaces]\ndataset = \"people\"\nzones = [\"bridge\"]\nmax_spaces = 20\nmax_space_gib = 100\nmax_total_gib = 500\n\
            socket = \"/run/s/spaces.sock\"\n";
        let s = Config::from_toml_str(base).unwrap().spaces.unwrap();
        assert_eq!((s.max_spaces, s.first_id), (20, 1_900_000_000));

        let refused = |from: &str, to: &str, why: &str| {
            assert!(base.contains(from), "{from}");
            let e = Config::from_toml_str(&base.replacen(from, to, 1)).unwrap_err();
            assert!(e.message().contains(why), "{to}: {e}");
        };
        refused(
            "dataset = \"people\"",
            "dataset = \"nobody\"",
            "unknown dataset",
        );
        refused(
            "data_dir = \"/s/d\"\n",
            "data_dir = \"/s/d\"\n[dataset.default_limits]\nfiles = 5\n",
            "each has a limit already",
        );
        // Nobody else gets at the spaces, and no other export takes one of their names.
        refused(
            "dataset = \"main\"",
            "dataset = \"people\"",
            "for spaces only",
        );
        refused(
            "[[export]]\nname = \"main\"",
            "[[export]]\nname = \"space-7\"",
            "another name",
        );
        refused(
            "data_dir = \"/s/d\"",
            "data_dir = \"/s/d\"\nroot_uid = 7",
            "root_uid = 0",
        );
        // A mount asks for no password, so no other machine may have one.
        for network in ["192.168.1.0/24", "127.0.0.0/7", "::/64", "100.64.0.0/10"] {
            refused("127.0.0.1/32", network, "");
        }
        refused("127.0.0.1/32", "192.168.1.0/24", "this machine only");
        refused("trusted = true", "trusted = false", "not marked trusted");
        refused("max_spaces = 20", "max_spaces = 0", "max_spaces");
        refused("max_spaces = 20", "max_spaces = 1025", "max_spaces");
        refused("max_space_gib = 100", "max_space_gib = 501", "larger");
        refused("max_total_gib = 500", "max_total_gib = 0", "max_total_gib");
        refused("max_spaces", "first_id = 65534\nmax_spaces", "first_id");
        for shown in [
            "shown_uid = 7",
            "shown_gid = 7",
            "shown_uid = 0\nshown_gid = 7",
        ] {
            refused("max_spaces", &format!("{shown}\nmax_spaces"), "shown_uid");
        }
        refused("/run/s/", "/run/a/", "another directory");
        refused("/run/s/", "/run/v/", "another directory");
        refused("/run/s/", "run/s/", "absolute");
        refused("[spaces]\n", "[spaces]\nsize = 1\n", "unknown field");
    }

    #[test]
    fn neronet_rules() {
        let base = "config_version = 2\n\
            [[zone]]\nname = \"mesh\"\ntrusted = true\ncidrs = [\"100.64.0.0/10\"]\n\
            [[zone]]\nname = \"lan\"\ntrusted = true\ncidrs = [\"192.0.2.0/24\"]\n\
            [[listener]]\nname = \"nfs\"\nprotocol = \"nfs\"\naddress = \"100.64.0.1\"\nport = 2049\nzones = [\"mesh\"]\n\
            [neronet]\nzone = \"mesh\"\nsocket = \"/run/neronet/whois.sock\"\ninterface = \"nero0\"\n\
            [[neronet.person]]\nid = \"usr-7\"\nuid = 1000\ngid = 1000\ngroups = [100]\n";
        let n = Config::from_toml_str(base).unwrap().neronet.unwrap();
        assert_eq!((n.people.len(), n.people[0].uid), (1, 1000));

        let person = |id: &str, uid: u32, gid: u32, groups: &str| {
            format!(
                "[[neronet.person]]\nid = \"{id}\"\nuid = {uid}\ngid = {gid}\ngroups = [{groups}]\n"
            )
        };
        let sixteen = (1..=16)
            .map(|n| n.to_string())
            .collect::<Vec<_>>()
            .join(",");
        for (text, want) in [
            (
                base.replace("zone = \"mesh\"\nsocket", "zone = \"nowhere\"\nsocket"),
                "unknown zone",
            ),
            (base.replace("/run/", "run/"), "absolute path"),
            (base.replace("nero0", "a/b"), "interface name"),
            (base.replace("nero0", "sixteen-letters-"), "interface name"),
            (
                base.replace("zones = [\"mesh\"]", "zones = [\"mesh\", \"lan\"]"),
                "listener of its own",
            ),
            (
                base.replace(
                    "\"nfs\"\naddress = \"100.64.0.1\"",
                    "\"metrics\"\nallow_remote = true\naddress = \"100.64.0.1\"",
                ),
                "not served in the [neronet] zone",
            ),
            (
                format!("{base}{}", person("usr-7", 1001, 1, "")),
                "used twice",
            ),
            (
                format!("{base}{}", person("usr-8", 1000, 1, "")),
                "already belongs",
            ),
            (format!("{base}{}", person("", 1001, 1, "")), "is not valid"),
            (
                format!("{base}{}", person("usr-8", 0, 1, "")),
                "must not be 0",
            ),
            (
                format!("{base}{}", person("usr-8", 1001, 0, "")),
                "must not be 0",
            ),
            (
                format!("{base}{}", person("usr-8", 1001, 1, "5, 0")),
                "must not be 0",
            ),
            (
                format!("{base}{}", person("usr-8", u32::MAX, 1, "")),
                "must not be 0",
            ),
            (
                format!("{base}{}", person("usr-8", 1001, 1, &sixteen)),
                "16 groups",
            ),
        ] {
            let e = Config::from_toml_str(&text).unwrap_err();
            assert!(e.message().contains(want), "{want}: {e}");
        }
        let v1 =
            Config::from_toml_str("config_version = 1\n[neronet]\nzone = \"x\"\n").unwrap_err();
        assert!(v1.message().contains("need config_version = 2"), "{v1}");
    }

    #[test]
    fn example_file_decodes_to_the_defaults() {
        let mut c = Config::from_toml_str(EXAMPLE).unwrap();
        // The one key that is on in the packaged file and off without it.
        let socket = c.admin.take().unwrap().socket;
        assert_eq!(socket, std::path::Path::new("/run/nerofs/admin.sock"));
        assert_eq!(c, Config::default());
        assert_eq!(c.config_version, CONFIG_VERSION);
    }

    #[test]
    fn minimal_file_uses_defaults() {
        let c = Config::from_toml_str("config_version = 1\n").unwrap();
        assert_eq!(c.log.level, LogLevel::Info);
        assert_eq!(c.log.format, LogFormat::Text);
    }

    #[test]
    fn values_are_read() {
        let c = Config::from_toml_str(
            "config_version = 1\n[log]\nlevel = \"trace\"\nformat = \"json\"\n",
        )
        .unwrap();
        assert_eq!(
            (c.log.level, c.log.format),
            (LogLevel::Trace, LogFormat::Json)
        );
    }

    #[test]
    fn unknown_keys_are_rejected_with_their_line() {
        let top = Config::from_toml_str("config_version = 1\nlistn = \"x\"\n").unwrap_err();
        assert_eq!(top.line(), Some(2), "{top}");
        assert!(top.message().contains("listn"), "{top}");

        let nested =
            Config::from_toml_str("config_version = 1\n\n[log]\nlevl = \"info\"\n").unwrap_err();
        assert_eq!(nested.line(), Some(4), "{nested}");
        assert!(nested.message().contains("levl"), "{nested}");

        let table = Config::from_toml_str("config_version = 1\n[logs]\n").unwrap_err();
        assert!(table.message().contains("logs"), "{table}");
    }

    #[test]
    fn bad_values_are_rejected() {
        for bad in [
            "config_version = 1\n[log]\nlevel = \"loud\"\n",
            "config_version = 1\n[log]\nformat = 3\n",
            "config_version = 1\nlog = 5\n",
            "config_version = \"1\"\n",
            "config_version = 1\nconfig_version = 1\n",
        ] {
            assert!(Config::from_toml_str(bad).is_err(), "{bad:?}");
        }
    }

    #[test]
    fn version_is_required_and_must_be_supported() {
        let missing = Config::from_toml_str("[log]\n").unwrap_err();
        assert!(missing.message().contains("config_version"), "{missing}");

        // Inside a table it is not the top-level key; the message says where it must go.
        let in_table = Config::from_toml_str("[log]\nconfig_version = 1\n").unwrap_err();
        assert!(in_table.message().contains("top-level"), "{in_table}");

        let float = Config::from_toml_str("config_version = 1.0\n").unwrap_err();
        assert_eq!(float.line(), Some(1), "{float}");

        for v in ["0", "-1"] {
            let e = Config::from_toml_str(&format!("config_version = {v}\n")).unwrap_err();
            assert!(e.message().contains("not valid"), "{e}");
        }
    }

    #[test]
    fn newer_version_is_refused_before_unknown_keys() {
        let e = Config::from_toml_str("# new\nconfig_version = 3\nnew_key = true\n[new_table]\n")
            .unwrap_err();
        assert!(e.message().contains("newer"), "{e}");
        assert!(
            e.message().contains('2') && e.message().contains('3'),
            "{e}"
        );
        assert_eq!(e.line(), Some(2), "{e}");
    }

    #[test]
    fn syntax_errors_have_a_position() {
        let e = Config::from_toml_str("config_version = 1\n[log\n").unwrap_err();
        assert_eq!(e.line(), Some(2), "{e}");
        assert!(e.to_string().starts_with("line 2, column "), "{e}");
    }

    #[test]
    fn oversized_and_non_utf8_input_is_rejected() {
        let mut big = b"config_version = 1\n".to_vec();
        big.resize(MAX_CONFIG_BYTES + 1, b'#');
        assert!(
            Config::from_toml_bytes(&big)
                .unwrap_err()
                .message()
                .contains("limit")
        );

        let e = Config::from_toml_bytes(b"config_version = 1\n# \xff\n").unwrap_err();
        assert!(e.message().contains("UTF-8"), "{e}");
        assert_eq!((e.line(), e.column()), (Some(2), Some(3)), "{e}");
    }

    #[test]
    fn deep_nesting_is_bounded_by_the_parser() {
        // Close to the 1 MiB limit, every nesting shape must hit toml's recursion limit (an
        // explicit error), never a stack overflow (THREAT_MODEL TM-CF-01). Checking the message
        // proves the limit exists: an unknown key alone would also give an error.
        let n = 120_000;
        let cases = [
            (
                "dotted key",
                format!("config_version = 1\na{} = 1\n", ".a".repeat(4 * n)),
            ),
            (
                "table header",
                format!("config_version = 1\n[a{}]\n", ".a".repeat(4 * n)),
            ),
            (
                "nested arrays",
                format!(
                    "config_version = 1\nx = {}{}\n",
                    "[".repeat(4 * n),
                    "]".repeat(4 * n)
                ),
            ),
            (
                "inline tables",
                format!(
                    "config_version = 1\nx = {}1{}\n",
                    "{a=".repeat(n),
                    "}".repeat(n)
                ),
            ),
            (
                "before version",
                format!("a{} = 1\nconfig_version = 1\n", ".a".repeat(4 * n)),
            ),
        ];
        for (name, text) in cases {
            assert!(text.len() <= MAX_CONFIG_BYTES, "{name}: {}", text.len());
            let e = Config::from_toml_str(&text).unwrap_err();
            assert!(e.message().contains("recursion"), "{name}: {e}");
        }
    }

    #[test]
    fn line_col_handles_ends_and_multibyte_characters() {
        assert_eq!(super::line_col("ab\ncd", 0), (1, 1));
        assert_eq!(super::line_col("ab\ncd", 3), (2, 1));
        assert_eq!(super::line_col("ab\ncd", 5), (2, 3));
        assert_eq!(super::line_col("ab", 99), (1, 3));
        // 'é' is 2 bytes: offset 1 is inside it and clamps back to its start.
        assert_eq!(super::line_col("éx", 1), (1, 1));
        assert_eq!(super::line_col("éx", 2), (1, 2));
    }

    #[test]
    fn converts_to_core_error() {
        let e: Error = Config::from_toml_str("").unwrap_err().into();
        assert_eq!(e.kind(), ErrorKind::InvalidConfig);
    }

    const TRUSTED_ZONE: &str =
        "[[zone]]\nname = \"lan\"\ntrusted = true\ncidrs = [\"192.0.2.0/24\"]\n";

    fn v2(body: &str) -> String {
        format!("config_version = 2\n{body}")
    }

    fn refused(body: &str) -> String {
        Config::from_toml_str(&v2(body)).unwrap_err().to_string()
    }

    const FULL: &str = "\
config_version = 2

[[zone]]
name = \"lan\"
trusted = true
cidrs = [\"192.0.2.0/24\", \"2001:db8::/32\"]

[[zone]]
name = \"guest\"
cidrs = [\"198.51.100.0/24\"]

[[listener]]
name = \"nfs-lan\"
protocol = \"nfs\"
address = \"192.0.2.10\"
port = 2049
zones = [\"lan\"]
max_connections = 100
max_connections_per_peer = 4
pre_auth_idle_timeout_secs = 10

[[dataset]]
name = \"main\"
journal_dir = \"/srv/nerofs/journal/main\"
metadata_dir = \"/srv/nerofs/metadata/main\"
data_dir = \"/srv/nerofs/data/main\"
";

    #[test]
    fn schema_two_tables_are_read() {
        let c = Config::from_toml_str(FULL).unwrap();
        assert_eq!(c.config_version, 2);
        assert_eq!(c.zones.len(), 2);
        assert!(c.zones[0].trusted && !c.zones[1].trusted);
        assert_eq!(c.zones[0].cidrs.len(), 2);
        let l = &c.listeners[0];
        assert_eq!(
            (l.name.as_str(), l.protocol, l.port),
            ("nfs-lan", Protocol::Nfs, 2049)
        );
        assert_eq!(l.address.to_string(), "192.0.2.10");
        assert_eq!(
            (
                l.max_connections,
                l.max_connections_per_peer,
                l.pre_auth_idle_timeout_secs
            ),
            (100, 4, 10)
        );
        assert_eq!(c.datasets[0].name, "main");
    }

    #[test]
    fn listener_tls_is_for_nfs_and_requires_tls_unless_told_otherwise() {
        let listener = |protocol: &str, tls: &str| {
            format!(
                "{TRUSTED_ZONE}[[listener]]\nname = \"a\"\nprotocol = \"{protocol}\"\naddress = \"::1\"\nport = 0\nzones = [\"lan\"]\n\
                 [listener.tls]\ncert_file = \"/etc/c.pem\"\nkey_file = \"/etc/k.pem\"\n{tls}"
            )
        };
        let ca = "client_ca_file = \"/etc/ca.pem\"\n";
        let c = Config::from_toml_str(&v2(&listener("nfs", ca))).unwrap();
        let tls = c.listeners[0].tls.as_ref().unwrap();
        assert!(tls.required && tls.client_ca_file.is_some());
        let e = refused(&listener("nfs", &format!("required = false\n{ca}")));
        assert!(e.contains("client_ca_file needs required = true"), "{e}");
        Config::from_toml_str(&v2(&listener("nfs", "required = false\n"))).unwrap();
        for protocol in ["rpcbind", "metrics"] {
            let e = refused(&listener(protocol, ""));
            assert!(e.contains("tls is only for the nfs protocol"), "{e}");
        }
        let e = refused(&listener("nfs", "client_ca_file = \"ca.pem\"\n"));
        assert!(e.contains("absolute path"), "{e}");
        assert!(refused(&listener("nfs", "verify = false\n")).contains("unknown field"));
    }

    #[test]
    fn listener_limits_have_documented_defaults() {
        let body = format!(
            "{TRUSTED_ZONE}[[listener]]\nname = \"a\"\nprotocol = \"nfs\"\naddress = \"::1\"\nport = 0\nzones = [\"lan\"]\n"
        );
        let c = Config::from_toml_str(&v2(&body)).unwrap();
        let l = &c.listeners[0];
        assert_eq!(l.max_connections, DEFAULT_MAX_CONNECTIONS);
        assert_eq!(l.max_connections_per_peer, DEFAULT_MAX_CONNECTIONS_PER_PEER);
        assert_eq!(
            l.pre_auth_idle_timeout_secs,
            DEFAULT_PRE_AUTH_IDLE_TIMEOUT_SECS
        );
        assert_eq!(
            (
                DEFAULT_MAX_CONNECTIONS,
                DEFAULT_MAX_CONNECTIONS_PER_PEER,
                DEFAULT_PRE_AUTH_IDLE_TIMEOUT_SECS
            ),
            (256, 16, 30)
        );
    }

    #[test]
    fn default_config_has_no_zone_listener_or_dataset() {
        for text in ["config_version = 2\n", "config_version = 1\n"] {
            let c = Config::from_toml_str(text).unwrap();
            assert!(c.zones.is_empty() && c.listeners.is_empty() && c.datasets.is_empty());
        }
        Config::default().validate().unwrap();
    }

    #[test]
    fn schema_one_files_still_load() {
        let c = Config::from_toml_str("config_version = 1\n[log]\nlevel = \"debug\"\n").unwrap();
        assert_eq!(c.config_version, MIN_CONFIG_VERSION);
        assert_eq!(c.log.level, LogLevel::Debug);
        assert!(c.listeners.is_empty());
    }

    #[test]
    fn schema_one_with_new_tables_says_to_bump_the_version() {
        for table in [
            "[[zone]]\nname = \"a\"\ncidrs = [\"192.0.2.0/24\"]\n",
            "[[listener]]\nname = \"a\"\n",
            "[[dataset]]\nname = \"a\"\n",
        ] {
            let e = Config::from_toml_str(&format!("config_version = 1\n{table}")).unwrap_err();
            assert!(e.message().contains("need config_version = 2"), "{e}");
            assert_eq!(e.line(), Some(1), "{e}");
        }
        // A real typo in a schema-1 file is still reported as an unknown key.
        let typo = Config::from_toml_str("config_version = 1\nlogg = 1\n").unwrap_err();
        assert!(typo.message().contains("logg"), "{typo}");
    }

    #[test]
    fn unknown_keys_in_the_new_tables_are_rejected_with_their_line() {
        let e = Config::from_toml_str(&v2(
            "[[zone]]\nname = \"lan\"\ncidrs = [\"192.0.2.0/24\"]\ntrustd = true\n",
        ))
        .unwrap_err();
        assert_eq!(e.line(), Some(5), "{e}");
        assert!(e.message().contains("trustd"), "{e}");
        let e = Config::from_toml_str(&v2(&format!(
            "{TRUSTED_ZONE}[[listener]]\nname = \"a\"\nprotocol = \"nfs\"\naddress = \"::1\"\nport = 1\nzones = [\"lan\"]\nexport = 1\n"
        )))
        .unwrap_err();
        assert!(e.message().contains("export"), "{e}");
    }

    #[test]
    fn missing_and_wrong_listener_keys_are_rejected() {
        let zone = TRUSTED_ZONE;
        for tail in [
            "name = \"a\"\nprotocol = \"nfs\"\nport = 1\nzones = [\"lan\"]\n", // no address
            "name = \"a\"\nprotocol = \"nfs\"\naddress = \"::1\"\nzones = [\"lan\"]\n", // no port
            "name = \"a\"\nprotocol = \"nfs\"\naddress = \"::1\"\nport = 65536\nzones = [\"lan\"]\n",
            "name = \"a\"\nprotocol = \"smb\"\naddress = \"::1\"\nport = 1\nzones = [\"lan\"]\n",
            "name = \"a\"\nprotocol = \"nfs\"\naddress = \"localhost\"\nport = 1\nzones = [\"lan\"]\n",
            "protocol = \"nfs\"\naddress = \"::1\"\nport = 1\nzones = [\"lan\"]\n", // no name
        ] {
            let body = format!("{zone}[[listener]]\n{tail}");
            assert!(Config::from_toml_str(&v2(&body)).is_err(), "{tail}");
        }
    }

    #[test]
    fn a_listener_without_zones_is_refused() {
        let e = refused(&format!(
            "{TRUSTED_ZONE}[[listener]]\nname = \"a\"\nprotocol = \"nfs\"\naddress = \"::1\"\nport = 1\nzones = []\n"
        ));
        assert!(
            e.contains("no zones") && e.contains("does not start"),
            "{e}"
        );
        let e = refused(
            "[[listener]]\nname = \"a\"\nprotocol = \"nfs\"\naddress = \"::1\"\nport = 1\nzones = []\n",
        );
        assert!(e.contains("no zones"), "{e}");
    }

    #[test]
    fn a_listener_naming_an_unknown_zone_is_refused() {
        let e = refused(&format!(
            "{TRUSTED_ZONE}[[listener]]\nname = \"a\"\nprotocol = \"nfs\"\naddress = \"::1\"\nport = 1\nzones = [\"lan\", \"lna\"]\n"
        ));
        assert!(e.contains("unknown zone \"lna\""), "{e}");
        // `unknown` can never be bound, even though it is a zone name in the audit log.
        let e = refused(&format!(
            "{TRUSTED_ZONE}[[listener]]\nname = \"a\"\nprotocol = \"nfs\"\naddress = \"::1\"\nport = 1\nzones = [\"unknown\"]\n"
        ));
        assert!(e.contains("unknown zone \"unknown\""), "{e}");
    }

    #[test]
    fn an_nfs_listener_on_a_zone_that_is_not_trusted_is_refused() {
        let e = refused(
            "[[zone]]\nname = \"guest\"\ncidrs = [\"198.51.100.0/24\"]\n[[listener]]\nname = \"a\"\nprotocol = \"nfs\"\naddress = \"::1\"\nport = 1\nzones = [\"guest\"]\n",
        );
        assert!(
            e.contains("not marked trusted") && e.contains("ADR-0008"),
            "{e}"
        );
        // One untrusted zone among trusted ones is enough to refuse.
        let e = refused(&format!(
            "{TRUSTED_ZONE}[[zone]]\nname = \"guest\"\ncidrs = [\"198.51.100.0/24\"]\n[[listener]]\nname = \"a\"\nprotocol = \"nfs\"\naddress = \"::1\"\nport = 1\nzones = [\"lan\", \"guest\"]\n"
        ));
        assert!(e.contains("\"guest\""), "{e}");
    }

    #[test]
    fn equal_prefixes_in_different_zones_are_refused() {
        let e = refused(
            "[[zone]]\nname = \"a\"\ncidrs = [\"198.51.100.0/24\"]\n[[zone]]\nname = \"b\"\ncidrs = [\"198.51.100.0/24\"]\n",
        );
        assert!(
            e.contains("ambiguous") && e.contains("198.51.100.0/24"),
            "{e}"
        );
        // Different lengths nest legitimately (the longer prefix wins), and the same prefix twice
        // in one zone is only redundant.
        Config::from_toml_str(&v2(
            "[[zone]]\nname = \"a\"\ncidrs = [\"198.51.100.0/24\", \"198.51.100.0/24\"]\n[[zone]]\nname = \"b\"\ncidrs = [\"198.51.100.128/25\"]\n",
        ))
        .unwrap();
        // The same bits in different families are different networks.
        Config::from_toml_str(&v2(
            "[[zone]]\nname = \"a\"\ncidrs = [\"0.0.0.0/8\"]\n[[zone]]\nname = \"b\"\ncidrs = [\"::/8\"]\n",
        ))
        .unwrap();
    }

    #[test]
    fn zone_rules() {
        // A trusted zone may not be the whole address space; an untrusted one may be.
        let e = refused("[[zone]]\nname = \"a\"\ntrusted = true\ncidrs = [\"0.0.0.0/0\"]\n");
        assert!(e.contains("trusted zone may not contain"), "{e}");
        let e = refused("[[zone]]\nname = \"a\"\ntrusted = true\ncidrs = [\"::/0\"]\n");
        assert!(e.contains("trusted zone may not contain"), "{e}");
        Config::from_toml_str(&v2("[[zone]]\nname = \"a\"\ncidrs = [\"0.0.0.0/0\"]\n")).unwrap();
        // Names.
        for bad in [
            "",
            "Lan",
            "1lan",
            "a b",
            "a.b",
            "unknown",
            "a".repeat(33).as_str(),
        ] {
            let e = refused(&format!(
                "[[zone]]\nname = \"{bad}\"\ncidrs = [\"192.0.2.0/24\"]\n"
            ));
            assert!(e.contains("name"), "{bad:?}: {e}");
        }
        Config::from_toml_str(&v2(&format!(
            "[[zone]]\nname = \"{}\"\ncidrs = [\"192.0.2.0/24\"]\n",
            "a".repeat(32)
        )))
        .unwrap();
        let e = refused(
            "[[zone]]\nname = \"a\"\ncidrs = [\"192.0.2.0/24\"]\n[[zone]]\nname = \"a\"\ncidrs = [\"198.51.100.0/24\"]\n",
        );
        assert!(e.contains("used twice"), "{e}");
        let e = refused("[[zone]]\nname = \"a\"\ncidrs = []\n");
        assert!(e.contains("cidrs must list"), "{e}");
        let e = refused("[[zone]]\nname = \"a\"\ncidrs = [\"192.0.2.1/24\"]\n");
        assert!(e.contains("host bits"), "{e}");
    }

    #[test]
    fn trusted_zones_may_not_overlap_link_local_ranges() {
        for cidr in [
            "fe80::/10",
            "fe80::/64",
            "fe80::1/128",
            "fe00::/8",
            "fc00::/6",
            "169.254.0.0/16",
            "169.254.7.0/24",
            "169.254.0.0/15",
            "128.0.0.0/1",
        ] {
            let e = refused(&format!(
                "[[zone]]
name = \"a\"
trusted = true
cidrs = [\"{cidr}\"]
"
            ));
            assert!(e.contains("link-local"), "{cidr}: {e}");
            // An untrusted zone may list it.
            Config::from_toml_str(&v2(&format!(
                "[[zone]]
name = \"a\"
cidrs = [\"{cidr}\"]
"
            )))
            .unwrap();
        }
        for cidr in [
            // `fd00::/8` (ULA) is tested explicitly as a non-link-local IPv6 prefix.
            "fd00::/8",
            "fec0::/10",
            "169.253.0.0/16",
            "169.255.0.0/16",
            "192.0.2.0/24",
        ] {
            Config::from_toml_str(&v2(&format!(
                "[[zone]]
name = \"a\"
trusted = true
cidrs = [\"{cidr}\"]
"
            )))
            .unwrap();
        }
    }

    #[test]
    fn counts_are_bounded() {
        let zones: String = (0..65)
            .map(|i| format!("[[zone]]\nname = \"z{i}\"\ncidrs = [\"2001:db8:{i:x}::/48\"]\n"))
            .collect();
        assert!(refused(&zones).contains("limit is 64"));
        let cidrs = (0..257)
            .map(|i| format!("\"2001:db8:{i:x}::/48\""))
            .collect::<Vec<_>>();
        let e = refused(&format!(
            "[[zone]]\nname = \"a\"\ncidrs = [{}]\n",
            cidrs.join(", ")
        ));
        assert!(e.contains("1 to 256"), "{e}");
    }

    #[test]
    fn metrics_listeners_are_loopback_unless_opted_in() {
        let listener = |protocol: &str, address: &str, extra: &str| {
            format!(
                "{TRUSTED_ZONE}[[listener]]\nname = \"m\"\nprotocol = \"{protocol}\"\naddress = \"{address}\"\nport = 9464\nzones = [\"lan\"]\n{extra}"
            )
        };
        for address in ["127.0.0.1", "127.0.0.9", "::1", "::ffff:127.0.0.1"] {
            let c = Config::from_toml_str(&v2(&listener("metrics", address, ""))).unwrap();
            assert_eq!(c.listeners[0].protocol, Protocol::Metrics);
            assert!(!c.listeners[0].allow_remote);
        }
        for address in ["192.0.2.10", "2001:db8::1", "::ffff:192.0.2.10"] {
            let e = refused(&listener("metrics", address, ""));
            assert!(e.contains("allow_remote"), "{address}: {e}");
            Config::from_toml_str(&v2(&listener("metrics", address, "allow_remote = true\n")))
                .unwrap();
        }
        for address in ["0.0.0.0", "::", "::ffff:0.0.0.0"] {
            for extra in ["", "allow_remote = true\n"] {
                let e = refused(&listener("metrics", address, extra));
                assert!(e.contains("every address"), "{address}: {e}");
            }
        }
        let e = refused(&listener("nfs", "192.0.2.10", "allow_remote = true\n"));
        assert!(e.contains("only for the metrics protocol"), "{e}");
        let untrusted =
            listener("metrics", "127.0.0.1", "").replace("trusted = true", "trusted = false");
        assert!(refused(&untrusted).contains("not marked trusted"));
    }

    #[test]
    fn listener_rules() {
        let listener = |extra: &str| {
            format!(
                "{TRUSTED_ZONE}[[listener]]\nname = \"a\"\nprotocol = \"nfs\"\naddress = \"127.0.0.1\"\nport = 2049\nzones = [\"lan\"]\n{extra}"
            )
        };
        for (extra, msg) in [
            ("max_connections = 0\n", "at least 1"),
            ("max_connections_per_peer = 0\n", "at least 1"),
            (
                "max_connections = 4\nmax_connections_per_peer = 5\n",
                "larger than",
            ),
            ("pre_auth_idle_timeout_secs = 0\n", "1 to 3600"),
            ("pre_auth_idle_timeout_secs = 3601\n", "1 to 3600"),
        ] {
            let e = refused(&listener(extra));
            assert!(e.contains(msg), "{extra}: {e}");
        }
        Config::from_toml_str(&v2(&listener("pre_auth_idle_timeout_secs = 3600\n"))).unwrap();
        // The same socket twice (port 0 is exempt: the OS picks different ports).
        let twice = format!(
            "{}[[listener]]\nname = \"b\"\nprotocol = \"nfs\"\naddress = \"127.0.0.1\"\nport = 2049\nzones = [\"lan\"]\n",
            listener("")
        );
        assert!(refused(&twice).contains("already used"));
        let same_name = format!(
            "{}[[listener]]\nname = \"a\"\nprotocol = \"nfs\"\naddress = \"127.0.0.1\"\nport = 2050\nzones = [\"lan\"]\n",
            listener("")
        );
        assert!(refused(&same_name).contains("used twice"));
        let zero = |n: &str| {
            format!(
                "[[listener]]\nname = \"{n}\"\nprotocol = \"nfs\"\naddress = \"127.0.0.1\"\nport = 0\nzones = [\"lan\"]\n"
            )
        };
        Config::from_toml_str(&v2(&format!("{TRUSTED_ZONE}{}{}", zero("a"), zero("b")))).unwrap();
    }

    #[test]
    fn dataset_rules() {
        let ds = |name: &str, j: &str, m: &str, d: &str| {
            format!(
                "[[dataset]]\nname = \"{name}\"\njournal_dir = \"{j}\"\nmetadata_dir = \"{m}\"\ndata_dir = \"{d}\"\n"
            )
        };
        Config::from_toml_str(&v2(&format!(
            "{}{}",
            ds("a", "/j/a", "/m/a", "/d/a"),
            ds("b", "/j/b", "/m/b", "/d/b")
        )))
        .unwrap();
        for (body, msg) in [
            (ds("a", "j/a", "/m/a", "/d/a"), "absolute"),
            (ds("a", "/j/a", "/m/a", "/d/../a"), ".."),
            (ds("a", "/x", "/x", "/d"), "same as or inside"),
            (ds("a", "/x", "/x/m", "/d"), "same as or inside"),
            (ds("a", "/x/j", "/x", "/d"), "same as or inside"),
            (
                format!(
                    "{}{}",
                    ds("a", "/j/a", "/m/a", "/d/a"),
                    ds("b", "/j/b", "/m/b", "/d/a/sub")
                ),
                "same as or inside",
            ),
            (
                format!(
                    "{}{}",
                    ds("a", "/j/a", "/m/a", "/d/a"),
                    ds("a", "/j/b", "/m/b", "/d/b")
                ),
                "used twice",
            ),
            (ds("Bad", "/j", "/m", "/d"), "name"),
        ] {
            let e = refused(&body);
            assert!(e.contains(msg), "{body}: {e}");
        }
        // Siblings whose names merely share a prefix are not nested.
        Config::from_toml_str(&v2(&format!(
            "{}{}",
            ds("a", "/j/a", "/m/a", "/d/a"),
            ds("b", "/j/ab", "/m/ab", "/d/ab")
        )))
        .unwrap();

        // root_uid, root_gid, root_mode defaults and validation (R-MB2-45).
        let c = Config::from_toml_str(&v2(&ds("a", "/j/a", "/m/a", "/d/a"))).unwrap();
        assert_eq!(c.datasets[0].root_uid, 0);
        assert_eq!(c.datasets[0].root_gid, 0);
        assert_eq!(c.datasets[0].root_mode, "0755");
        assert_eq!(c.datasets[0].root_mode_bits(), 0o755);

        let custom = Config::from_toml_str(&v2(&format!(
            "{}root_uid = 1000\nroot_gid = 1000\nroot_mode = \"0750\"\n",
            ds("a", "/j/a", "/m/a", "/d/a")
        )))
        .unwrap();
        assert_eq!(custom.datasets[0].root_uid, 1000);
        assert_eq!(custom.datasets[0].root_gid, 1000);
        assert_eq!(custom.datasets[0].root_mode_bits(), 0o750);

        let short = Config::from_toml_str(&v2(&format!(
            "{}root_mode = \"700\"\n",
            ds("a", "/j/a", "/m/a", "/d/a")
        )))
        .unwrap();
        assert_eq!(short.datasets[0].root_mode_bits(), 0o700);

        for bad in ["", "0855", "4755", "rwxr-xr-x", "75", "00755"] {
            let body = format!("{}root_mode = \"{bad}\"\n", ds("a", "/j/a", "/m/a", "/d/a"));
            let e = refused(&body);
            assert!(e.contains("root_mode"), "{bad}: {e}");
        }
    }

    #[test]
    fn validate_catches_an_edited_config() {
        let mut c = Config::from_toml_str(FULL).unwrap();
        c.validate().unwrap();
        c.listeners[0].zones.clear();
        assert!(c.validate().unwrap_err().message().contains("no zones"));
        let mut c = Config::from_toml_str(FULL).unwrap();
        c.zones[0].trusted = false;
        assert!(
            c.validate()
                .unwrap_err()
                .message()
                .contains("not marked trusted")
        );
    }

    const DATASET_A: &str = "[[dataset]]\nname = \"tank\"\njournal_dir = \"/j/t\"\nmetadata_dir = \"/m/t\"\ndata_dir = \"/d/t\"\n";

    fn export_body(extra: &str) -> String {
        format!(
            "{TRUSTED_ZONE}{DATASET_A}[[export]]\nname = \"proj\"\ndataset = \"tank\"\nzones = [\"lan\"]\n{extra}"
        )
    }

    #[test]
    fn exports_are_read_with_documented_defaults() {
        let c = Config::from_toml_str(&v2(&export_body(""))).unwrap();
        let e = &c.exports[0];
        assert_eq!(
            (e.name.as_str(), e.dataset.as_str(), e.path.as_str()),
            ("proj", "tank", "/")
        );
        assert!(e.root_squash && e.require_reserved_port && !e.all_squash);
        assert_eq!((e.anon_uid, e.anon_gid), (65534, 65534));
        let c = Config::from_toml_str(&v2(&export_body(
            "path = \"/a/b\"\nroot_squash = false\nall_squash = true\nrequire_reserved_port = false\nanon_uid = 1000\nanon_gid = 1001\n",
        )))
        .unwrap();
        let e = &c.exports[0];
        assert_eq!(e.path, "/a/b");
        assert!(!e.root_squash && !e.require_reserved_port && e.all_squash);
        assert_eq!((e.anon_uid, e.anon_gid), (1000, 1001));
    }

    #[test]
    fn rpcbind_is_a_protocol_that_needs_a_trusted_zone() {
        let ok = format!(
            "{TRUSTED_ZONE}[[listener]]\nname = \"pm\"\nprotocol = \"rpcbind\"\naddress = \"127.0.0.1\"\nport = 0\nzones = [\"lan\"]\n"
        );
        let c = Config::from_toml_str(&v2(&ok)).unwrap();
        assert_eq!(c.listeners[0].protocol, Protocol::Rpcbind);
        assert_eq!(Protocol::Rpcbind.as_str(), "rpcbind");
        let bad = "[[zone]]\nname = \"guest\"\ncidrs = [\"198.51.100.0/24\"]\n[[listener]]\nname = \"pm\"\nprotocol = \"rpcbind\"\naddress = \"127.0.0.1\"\nport = 0\nzones = [\"guest\"]\n";
        assert!(refused(bad).contains("not marked trusted"));
    }

    #[test]
    fn export_rules() {
        for (extra, msg) in [
            ("path = \"a\"\n", "must start with /"),
            ("path = \"/a/\"\n", "must not end with /"),
            ("path = \"/a//b\"\n", "empty component"),
            ("path = \"/a/../b\"\n", "must not contain . or .."),
            ("path = \"/a/./b\"\n", "must not contain . or .."),
            ("path = \"/a\\u0000b\"\n", "NUL"),
            ("unknown_key = 1\n", "unknown field"),
        ] {
            let e = refused(&export_body(extra));
            assert!(e.contains(msg), "{extra}: {e}");
        }
        for extra in ["anon_uid = 0\n", "anon_gid = 0\n"] {
            assert!(
                refused(&export_body(extra)).contains("must not be 0"),
                "{extra}"
            );
        }
        for extra in ["anon_uid = 4294967295\n", "anon_gid = 4294967295\n"] {
            assert!(refused(&export_body(extra)).contains("no id"), "{extra}");
        }
        assert!(
            Config::from_toml_str(&v2(&export_body("anon_uid = 1000\nanon_gid = 1000\n"))).is_ok()
        );
        let long = format!("path = \"/{}\"\n", "x".repeat(256));
        assert!(refused(&export_body(&long)).contains("longer than 255"));
        let long = format!("path = \"/{}\"\n", "x/".repeat(600));
        assert!(refused(&export_body(&long)).contains("too long"));
        let missing = |text: &str| refused(text);
        assert!(
            missing(&format!(
                "{TRUSTED_ZONE}[[export]]\nname = \"p\"\ndataset = \"nope\"\nzones = [\"lan\"]\n"
            ))
            .contains("unknown dataset")
        );
        assert!(
            missing(&format!(
                "{TRUSTED_ZONE}{DATASET_A}[[export]]\nname = \"p\"\ndataset = \"tank\"\nzones = [\"nope\"]\n"
            ))
            .contains("unknown zone")
        );
        assert!(
            missing(&format!(
                "{TRUSTED_ZONE}{DATASET_A}[[export]]\nname = \"p\"\ndataset = \"tank\"\nzones = []\n"
            ))
            .contains("zones must list")
        );
        let untrusted = "[[zone]]\nname = \"guest\"\ncidrs = [\"198.51.100.0/24\"]\n";
        assert!(
            missing(&format!(
                "{untrusted}{DATASET_A}[[export]]\nname = \"p\"\ndataset = \"tank\"\nzones = [\"guest\"]\n"
            ))
            .contains("not marked trusted")
        );
        let twice = format!(
            "{}[[export]]\nname = \"proj\"\ndataset = \"tank\"\nzones = [\"lan\"]\n",
            export_body("")
        );
        assert!(refused(&twice).contains("used twice"));
        assert!(refused(&export_body("").replace("proj", "Bad")).contains("name"));
    }

    #[test]
    fn schema_one_with_an_export_says_to_bump_the_version() {
        let e = Config::from_toml_str(
            "config_version = 1\n[[export]]\nname = \"a\"\ndataset = \"b\"\nzones = [\"c\"]\n",
        )
        .unwrap_err();
        assert!(e.message().contains("need config_version = 2"), "{e}");
    }

    /// A dataset in object mode with `extra` keys, one holder of each kind and one S3 store.
    fn storage_config(extra: &str) -> String {
        format!(
            "config_version = 2\n\
             [[key_holder]]\nname = \"disk\"\nkind = \"local-file\"\ndir = \"/k/h\"\nkek_file = \"/k/kek\"\n\
             [[key_holder]]\nname = \"bao\"\nkind = \"openbao\"\nurl = \"https://bao:8200\"\ntoken_file = \"/k/token\"\n\
             [[s3]]\nname = \"far\"\nendpoint = \"https://s3.example\"\nbucket = \"b\"\ncredentials_file = \"/k/s3\"\n\
             [[dataset]]\nname = \"tank\"\njournal_dir = \"/d/j\"\nmetadata_dir = \"/d/m\"\ndata_dir = \"/d/d\"\n{extra}"
        )
    }

    #[test]
    fn storage_keys_are_read_with_their_defaults() {
        use super::{ChunkingConfig, DataMode, KeyHolderBackend, ProfileConfig};
        let c = Config::from_toml_str(&storage_config("")).unwrap();
        assert_eq!(c.datasets[0].mode, DataMode::Native);
        assert!(!c.datasets[0].encrypted());
        assert_eq!(c.datasets[0].profile, ProfileConfig::Posix);

        let c = Config::from_toml_str(&storage_config(
            "mode = \"object\"\nlocal_capacity_gib = 5\nkey_holder = \"bao\"\ns3 = \"far\"\nprofile = \"mixed\"\nchunking = \"large\"\n",
        ))
        .unwrap();
        let d = &c.datasets[0];
        assert!(d.encrypted(), "object mode is encrypted by default (Q2-13)");
        assert_eq!(
            (d.gc_interval(), d.gc_grace(), d.drain_interval()),
            (3600, 3600, 60)
        );
        assert_eq!(d.profile, ProfileConfig::Mixed);
        assert_eq!(d.chunking, Some(ChunkingConfig::Large));
        assert!(matches!(
            c.key_holders[1].backend().unwrap(),
            KeyHolderBackend::OpenBao {
                mount: "transit",
                ca_file: None,
                ..
            }
        ));
        assert!(c.s3[0].path_style);
    }

    #[test]
    fn scrub_is_on_by_default_and_its_rules_name_the_problem() {
        use super::ScrubConfig;
        let c = Config::from_toml_str(&storage_config("")).unwrap();
        let scrub = &c.datasets[0].scrub;
        assert_eq!(*scrub, ScrubConfig::default());
        assert!(scrub.enabled);
        assert_eq!((scrub.interval_days, scrub.max_mib_per_second), (30, 32));
        assert_eq!(
            (scrub.remote_interval(), scrub.remote_full_interval()),
            (7, 0)
        );

        let with = |keys: &str| storage_config(&format!("[dataset.scrub]\n{keys}\n"));
        let c = Config::from_toml_str(&with("enabled = false")).unwrap();
        assert!(!c.datasets[0].scrub.enabled);
        assert_eq!(c.datasets[0].scrub.interval_days, 30);
        for (keys, want) in [
            ("interval_days = 0", "interval_days must be 1 to 365"),
            ("interval_days = 366", "interval_days must be 1 to 365"),
            (
                "max_mib_per_second = 0",
                "max_mib_per_second must be 1 to 4096",
            ),
            ("remote_interval_days = 7", "remote_interval_days needs s3"),
            (
                "remote_full_interval_days = 0",
                "remote_full_interval_days needs s3",
            ),
            ("repair = true", "repair"),
        ] {
            let e = Config::from_toml_str(&with(keys)).unwrap_err();
            assert!(e.message().contains(want), "{keys}: {e}");
        }
        let far = "mode = \"object\"\nlocal_capacity_gib = 5\nkey_holder = \"disk\"\ns3 = \"far\"\n[dataset.scrub]\n";
        let ok = format!("{far}remote_interval_days = 0\nremote_full_interval_days = 90\n");
        let c = Config::from_toml_str(&storage_config(&ok)).unwrap();
        let scrub = &c.datasets[0].scrub;
        assert_eq!(
            (scrub.remote_interval(), scrub.remote_full_interval()),
            (0, 90)
        );
        let bad = format!("{far}remote_full_interval_days = 366\n");
        let e = Config::from_toml_str(&storage_config(&bad)).unwrap_err();
        assert!(e.message().contains("must be 0 to 365"), "{e}");
    }

    #[test]
    fn storage_rules_name_the_problem() {
        let object = "mode = \"object\"\nlocal_capacity_gib = 5\n";
        for (extra, want) in [
            ("encryption = true\n".to_owned(), "encryption needs mode"),
            ("s3 = \"far\"\n".to_owned(), "s3 needs mode"),
            ("mode = \"object\"\n".to_owned(), "local_capacity_gib"),
            (object.to_owned(), "needs key_holder"),
            (
                format!("{object}encryption = false\nkey_holder = \"disk\"\n"),
                "encryption = false",
            ),
            (
                format!("{object}key_holder = \"nope\"\n"),
                "unknown key_holder",
            ),
            (
                format!("{object}key_holder = \"disk\"\ns3 = \"nope\"\n"),
                "unknown s3",
            ),
            (
                format!("{object}encryption = false\ns3 = \"far\"\n"),
                "allow_unencrypted_s3",
            ),
            (
                format!("{object}key_holder = \"disk\"\ndrain_interval_secs = 5\n"),
                "needs s3",
            ),
            (
                format!("{object}key_holder = \"disk\"\ns3 = \"far\"\ndrain_interval_secs = 0\n"),
                "drain_interval_secs must be",
            ),
        ] {
            let e = Config::from_toml_str(&storage_config(&extra)).unwrap_err();
            assert!(e.message().contains(want), "{extra:?}: {e}");
        }
    }

    #[test]
    fn default_limits_need_a_number_and_no_spaces() {
        let none = Config::from_toml_str(&storage_config("")).unwrap();
        assert_eq!(none.datasets[0].default_limits, None);
        let with = |keys: &str| {
            Config::from_toml_str(&storage_config(&format!(
                "[dataset.default_limits]\n{keys}\n"
            )))
        };
        let limits = |space_gib, files| Some(super::DefaultLimitsConfig { space_gib, files });
        for (keys, want) in [
            ("space_gib = 100", limits(Some(100), None)),
            ("files = 1", limits(None, Some(1))),
            ("space_gib = 1\nfiles = 5", limits(Some(1), Some(5))),
        ] {
            assert_eq!(with(keys).unwrap().datasets[0].default_limits, want);
        }
        for (keys, want) in [
            ("", "give space_gib, files or both"),
            ("space_gib = 0", "space_gib must be 1 to"),
            ("space_gib = 1048577", "space_gib must be 1 to"),
            ("files = 0", "files must be 1 or more"),
            ("space = 5", "unknown field"),
        ] {
            let e = with(keys).unwrap_err();
            assert!(e.message().contains(want), "{keys}: {e}");
        }
    }

    #[test]
    fn many_changes_are_counted_only_with_the_table_and_its_numbers_have_limits() {
        let none = Config::from_toml_str(&storage_config("")).unwrap();
        assert_eq!(none.datasets[0].many_changes, None);
        // For plain files too: there it only tells.
        let with = |keys: &str| {
            Config::from_toml_str(&storage_config(&format!(
                "[dataset.many_changes]\n{keys}\n"
            )))
        };
        let read = |keys: &str| {
            let m = with(keys).unwrap().datasets[0].many_changes.unwrap();
            (m.files, m.files_a_day)
        };
        assert_eq!(read(""), (200, 1000));
        assert_eq!(read("files = 10\nfiles_a_day = 10"), (10, 10));
        assert_eq!(read("files_a_day = 1000000"), (200, 1_000_000));
        for (keys, want) in [
            ("files = 9", "files must be 10 to 1000000"),
            ("files_a_day = 1000001", "files_a_day must be 10 to 1000000"),
            ("files = 1001", "files_a_day is 1000 and must not be below"),
            ("files = -1", "invalid value"),
            ("file = 200", "unknown field"),
        ] {
            let e = with(keys).unwrap_err();
            assert!(e.message().contains(want), "{keys}: {e}");
        }
    }

    #[test]
    fn a_snapshot_schedule_has_all_its_numbers_or_is_refused() {
        let object = "mode = \"object\"\nlocal_capacity_gib = 5\nkey_holder = \"disk\"\n";
        let decode = |mode: &str, table: &str| {
            Config::from_toml_str(&storage_config(&format!(
                "{mode}[dataset.snapshots]\n{table}"
            )))
        };
        let numbers =
            |h, d, w, m| format!("hourly = {h}\ndaily = {d}\nweekly = {w}\nmonthly = {m}\n");
        let good = decode(object, &numbers(24, 30, 0, 0)).unwrap();
        let s = good.datasets[0].snapshots.unwrap();
        assert_eq!((s.hourly, s.daily, s.weekly, s.monthly), (24, 30, 0, 0));
        assert!(s.expire);
        let s = decode(object, &(numbers(0, 200, 0, 0) + "expire = false\n")).unwrap();
        assert!(!s.datasets[0].snapshots.unwrap().expire);
        let none = Config::from_toml_str(&storage_config(object)).unwrap();
        assert_eq!(none.datasets[0].snapshots, None);
        for (mode, table, why) in [
            (
                object,
                numbers(24, 30, 0, 0).replace("daily = 30\n", ""),
                "missing field `daily`",
            ),
            (
                object,
                numbers(24, 30, 0, 0) + "yearly = 1\n",
                "unknown field",
            ),
            (
                object,
                numbers(24, 30, 0, 0).replace("30", "-1"),
                "invalid value",
            ),
            (object, numbers(0, 0, 0, 0), "remove the table"),
            (object, numbers(100, 100, 1, 0), "1 to 200"),
            ("", numbers(24, 30, 0, 0), "needs mode = \"object\""),
        ] {
            let e = decode(mode, &table).unwrap_err();
            assert!(e.message().contains(why), "{table}: {e}");
        }
    }

    #[test]
    fn old_versions_need_one_person_behind_each_share() {
        let text = |admin: &str, more: &str| {
            format!(
                "config_version = 2\n[admin]\nsocket = \"/run/a/admin.sock\"\nview_socket = \"/run/v/view.sock\"\n{admin}\n\
                 [[zone]]\nname = \"here\"\ntrusted = true\ncidrs = [\"127.0.0.1/32\"]\n\
                 [[dataset]]\nname = \"main\"\njournal_dir = \"/d/j\"\nmetadata_dir = \"/d/m\"\ndata_dir = \"/d/d\"\n\
                 [[export]]\nname = \"anna\"\ndataset = \"main\"\nzones = [\"here\"]\nall_squash = true\nanon_uid = 1000\n\
                 [[export]]\nname = \"all\"\ndataset = \"main\"\nzones = [\"here\"]\n{more}"
            )
        };
        let socket = "versions_socket = \"/run/m/my.sock\"\n";
        let shares = |names: &str| format!("{socket}versions_shares = [{names}]");
        let good = Config::from_toml_str(&text(&shares("\"anna\""), "")).unwrap();
        let admin = good.admin.unwrap();
        assert_eq!(admin.versions_shares, ["anna"]);
        assert!(admin.versions_socket.is_some());
        let none = Config::from_toml_str(&text("", "")).unwrap().admin.unwrap();
        assert_eq!((none.versions_socket, none.versions_shares), (None, vec![]));

        let twin = "[[export]]\nname = \"twin\"\ndataset = \"main\"\nzones = [\"here\"]\nanon_uid = 1000\n";
        let spaces = "[[dataset]]\nname = \"people\"\njournal_dir = \"/p/j\"\nmetadata_dir = \"/p/m\"\ndata_dir = \"/p/d\"\n\
             [spaces]\ndataset = \"people\"\nzones = [\"here\"]\nmax_spaces = 3\nmax_space_gib = 1\nmax_total_gib = 2\n";
        let named_so = twin.replace("twin", "spaces").replace("1000", "1001");
        let beside = spaces.to_owned() + "socket = \"/run/m/spaces.sock\"\n";
        assert!(Config::from_toml_str(&text(&shares("\"spaces\", \"anna\""), spaces)).is_ok());
        for (admin, more, why) in [
            (socket.to_owned(), "", "needs versions_shares"),
            (
                "versions_shares = [\"anna\"]".to_owned(),
                "",
                "needs versions_socket",
            ),
            (shares("\"anna\", \"anna\""), "", "twice"),
            (shares("\"bruno\""), "", "unknown export"),
            (shares("\"all\""), "", "no single person"),
            (shares("\"anna\""), twin, "the same anon_uid"),
            (shares("\"spaces\""), "", "no [spaces] table"),
            (
                shares("\"spaces\""),
                &(spaces.to_owned() + &named_so),
                "another one",
            ),
            (shares("\"anna\""), &beside, "another directory"),
            (
                shares("\"anna\"").replace("/run/m", "/run/v"),
                "",
                "another directory",
            ),
            (
                shares("\"anna\"").replace("/run/m", "/run/a"),
                "",
                "another directory",
            ),
            (shares("\"anna\"").replace("/run/m", "m"), "", "absolute"),
        ] {
            let e = Config::from_toml_str(&text(&admin, more)).unwrap_err();
            assert!(e.message().contains(why), "{admin} {more}: {e}");
        }
    }

    #[test]
    fn a_record_of_changes_is_of_known_datasets_and_has_limits() {
        let text = |audit: &str, admin: &str| {
            format!(
                "config_version = 2\n{admin}\n\
                 [[dataset]]\nname = \"main\"\njournal_dir = \"/d/j\"\nmetadata_dir = \"/d/m\"\ndata_dir = \"/d/d\"\n\
                 [audit]\n{audit}\n"
            )
        };
        let admin = "[admin]\nsocket = \"/run/a/admin.sock\"\nview_socket = \"/run/v/view.sock\"";
        let main = "datasets = [\"main\"]\n";
        let audit = |text: &str| Config::from_toml_str(text).map(|c| c.audit.unwrap());
        let least = audit(&text(main, "")).unwrap();
        assert_eq!((least.keep_days, least.max_size_mib), (90, 1024));
        assert!(!least.opened && !least.strict && least.socket.is_none());
        let socket = main.to_owned() + "socket = \"/run/r/audit.sock\"";
        assert!(audit(&text(&socket, admin)).unwrap().socket.is_some());
        for (keys, admin, why) in [
            ("datasets = []", "", "at least one"),
            ("datasets = [\"other\"]", "", "unknown dataset"),
            ("datasets = [\"main\", \"main\"]", "", "twice"),
            (&(main.to_owned() + "keep_days = 0"), "", "keep_days"),
            (
                &(main.to_owned() + "max_size_mib = 127"),
                "",
                "max_size_mib",
            ),
            (&(main.to_owned() + "colour = 1"), "", "unknown field"),
            (&socket, "", "needs the table [admin]"),
            (
                &socket.replace("/run/r", "/run/a"),
                admin,
                "another directory",
            ),
            (
                &socket.replace("/run/r", "/run/v"),
                admin,
                "another directory",
            ),
            (&socket.replace("/run/r", "r"), admin, "absolute"),
        ] {
            let e = audit(&text(keys, admin)).unwrap_err();
            assert!(e.message().contains(why), "{keys}: {e}");
        }
    }

    #[test]
    fn secrets_and_keys_stay_out_of_the_file_and_the_datasets() {
        let base = storage_config("");
        for (from, to, want) in [
            ("\"/k/kek\"", "\"/d/m/kek\"", "outside the directories"),
            ("\"/k/h\"", "\"/d/d\"", "outside the directories"),
            ("\"/k/kek\"", "\"/k/h/kek\"", "must not be inside dir"),
            ("\"/k/token\"", "\"token\"", "absolute"),
            ("https://bao:8200", "http://bao:8200", "http://"),
            ("https://s3.example", "http://s3.example", "http://"),
            (
                "https://s3.example",
                "https://id:hunter2@s3.example",
                "user information",
            ),
            (
                "kind = \"openbao\"",
                "kind = \"local-file\"",
                "does not apply",
            ),
            ("dir = \"/k/h\"\n", "", "dir is required"),
        ] {
            let text = base.replacen(from, to, 1);
            assert_ne!(text, base);
            let e = Config::from_toml_str(&text).unwrap_err();
            assert!(e.message().contains(want), "{to:?}: {e}");
            assert!(!e.message().contains("hunter2"), "{e}");
        }
        // A place for key copies is away from all that it could be lost or copied with.
        for (place, want) in [
            ("/mnt/keys", ""),
            ("keys", "absolute"),
            ("/d/m/copies", "outside the directories"),
            ("/k/h/copies", "away from dir and kek_file"),
            ("/k", "away from dir and kek_file"),
        ] {
            let line = format!("dir = \"/k/h\"\ncopy_dir = \"{place}\"\n");
            let text = base.replacen("dir = \"/k/h\"\n", &line, 1);
            match Config::from_toml_str(&text) {
                Ok(_) => assert_eq!(want, "", "{place}"),
                Err(e) => assert!(
                    !want.is_empty() && e.message().contains(want),
                    "{place}: {e}"
                ),
            }
        }
        let wrong = base.replacen("token_file", "copy_dir = \"/mnt/keys\"\ntoken_file", 1);
        let e = Config::from_toml_str(&wrong).unwrap_err();
        assert!(e.message().contains("does not apply"), "{e}");
        // There is no key that takes a secret itself.
        for inline in ["secret_access_key", "access_key_id"] {
            let text = base.replacen("bucket =", &format!("{inline} = \"x\"\nbucket ="), 1);
            assert!(Config::from_toml_str(&text).is_err(), "{inline}");
        }
    }

    #[test]
    fn the_admin_channel_is_off_by_default_and_only_ever_a_path() {
        let decode = |rest: &str| Config::from_toml_str(&format!("config_version = 2\n{rest}"));
        assert_eq!(decode("").unwrap().admin, None);
        let on = decode("[admin]\nsocket = \"/run/nerofs/admin.sock\"").unwrap();
        assert_eq!(
            on.admin.unwrap().socket,
            std::path::Path::new("/run/nerofs/admin.sock")
        );
        for (table, why) in [
            ("[admin]", "missing field `socket`"),
            ("[admin]\nsocket = \"admin.sock\"", "absolute"),
            ("[admin]\nsocket = \"127.0.0.1:9000\"", "absolute"),
            ("[admin]\nsocket = \"/run/../etc/x\"", "`..`"),
            ("[admin]\nsocket = \"/\"", "name a file"),
            (
                "[admin]\nsocket = \"/a/s\"\nview_socket = \"v\"",
                "view_socket must be an absolute",
            ),
            (
                "[admin]\nsocket = \"/a/s\"\nview_socket = \"/a/v\"",
                "another directory",
            ),
            (
                "[admin]\nsocket = \"/a\"\naddress = \"0.0.0.0\"",
                "unknown field",
            ),
        ] {
            let e = decode(table).unwrap_err();
            assert!(e.message().contains(why), "{table}: {e}");
        }
        let long = format!("[admin]\nsocket = \"/{}\"", "a".repeat(107));
        assert!(decode(&long).unwrap_err().message().contains("107"));
        let old = "config_version = 1\n[admin]\nsocket = \"/a\"";
        let e = Config::from_toml_str(old).unwrap_err();
        assert!(e.message().contains("need config_version = 2"), "{e}");
    }

    const DIRS: &str = "journal_dir = \"/j\"\nmetadata_dir = \"/m\"\ndata_dir = \"/d\"\n";

    fn verdict(body: &str) -> Result<(), String> {
        Config::from_toml_str(&format!("config_version = 2\n{body}"))
            .map(|_| ())
            .map_err(|e| e.message().to_owned())
    }

    fn trusted_zone(name: &str, cidrs: &[&str]) -> String {
        format!("[[zone]]\nname = \"{name}\"\ntrusted = true\ncidrs = {cidrs:?}\n")
    }

    #[test]
    fn trusted_zones_may_not_cover_half_of_the_addresses_together() {
        let refused = |zones: &str| {
            let e = verdict(zones).unwrap_err();
            assert!(e.contains("half of all"), "{e}");
        };
        refused(&trusted_zone("z", &["0.0.0.0/1"]));
        refused(&trusted_zone("z", &["8000::/2", "::/2"]));
        // Every IPv4 address but the link-local range.
        let base = u32::from(std::net::Ipv4Addr::new(169, 254, 0, 0));
        let rest: Vec<String> = (1..=16u32)
            .map(|len| {
                let bit = 1u32 << (32 - len);
                let net = (base ^ bit) & !(bit - 1);
                format!("{}/{len}", std::net::Ipv4Addr::from(net))
            })
            .collect();
        let rest: Vec<&str> = rest.iter().map(String::as_str).collect();
        refused(&trusted_zone("z", &rest));
        // Spread over two zones.
        let a = trusted_zone("a", &["0.0.0.0/2"]);
        refused(&format!("{a}{}", trusted_zone("b", &["64.0.0.0/2"])));

        // A network inside another one does not count twice, and an untrusted zone does not count.
        let nested = ["0.0.0.0/2", "0.0.0.0/3", "32.0.0.0/3", "32.0.0.0/32"];
        verdict(&trusted_zone("z", &nested)).unwrap();
        let open = "[[zone]]\nname = \"o\"\ncidrs = [\"0.0.0.0/0\", \"::/0\"]\n";
        let private = [
            "10.0.0.0/8",
            "172.16.0.0/12",
            "192.168.0.0/16",
            "fd00::/8",
            "2000::/3",
        ];
        verdict(&format!("{open}{}", trusted_zone("z", &private))).unwrap();
    }

    #[test]
    fn listeners_that_cannot_both_be_bound_are_refused() {
        let pair = |a: &str, b: &str, second_port: u16| {
            let mut body = trusted_zone("z", &["192.0.2.0/24"]);
            for (name, address, port) in [("a", a, 2049), ("b", b, second_port)] {
                body.push_str(&format!(
                    "[[listener]]\nname = \"{name}\"\nprotocol = \"nfs\"\naddress = \"{address}\"\nport = {port}\nzones = [\"z\"]\n"
                ));
            }
            verdict(&body)
        };
        for (a, b) in [
            ("0.0.0.0", "192.0.2.1"),
            ("192.0.2.1", "0.0.0.0"),
            ("::", "2001:db8::1"),
            ("::ffff:192.0.2.1", "192.0.2.1"),
        ] {
            let e = pair(a, b, 2049).unwrap_err();
            assert!(e.contains("already used by another listener"), "{e}");
            pair(a, b, 2050).unwrap();
        }
        pair("192.0.2.1", "192.0.2.2", 2049).unwrap();
        // Depends on net.ipv6.bindv6only.
        pair("0.0.0.0", "::", 2049).unwrap();
    }

    #[test]
    fn a_listener_has_at_most_as_many_connections_as_the_service_has_files() {
        let with = |n: u32| {
            verdict(&format!(
                "{}[[listener]]\nname = \"a\"\nprotocol = \"nfs\"\naddress = \"192.0.2.1\"\nport = 2049\nzones = [\"z\"]\nmax_connections = {n}\n",
                trusted_zone("z", &["192.0.2.0/24"])
            ))
        };
        with(65_536).unwrap();
        for n in [65_537, u32::MAX] {
            assert!(with(n).unwrap_err().contains("at most 65536"));
        }
    }

    #[test]
    fn the_owner_of_a_new_dataset_is_a_real_id() {
        for key in ["root_uid", "root_gid"] {
            let with =
                |id: u32| verdict(&format!("[[dataset]]\nname = \"a\"\n{key} = {id}\n{DIRS}"));
            assert!(with(u32::MAX).unwrap_err().contains("no id"));
            with(u32::MAX - 1).unwrap();
        }
    }
}
