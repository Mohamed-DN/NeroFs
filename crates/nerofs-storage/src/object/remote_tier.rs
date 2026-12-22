// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Mohamed-DN and NeroFS contributors
// Additional permission under AGPL-3.0 section 7: NeroFS Plugin Exception 1.0 (LICENSE-EXCEPTION.md)

//! Remote tier orchestration: `HealthGate` offline mode, `RemoteCatalog`, drain pipeline with
//! post-upload verification (`INV-5`), rollback checking (`TM-RP-02`), ranged reads with `INV-6`
//! verification, optional local hydration, and sequential prefetch (`WP-2.2a`).

use std::collections::{BTreeMap, BTreeSet};
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::Duration;

use nerofs_core::crypto::{chunk_address, ct_eq};
use nerofs_core::id::{ChunkAddress, DatasetId};
use nerofs_core::time::{Clock, MonoInstant};
use nerofs_core::{Error, ErrorKind, Result};

use super::cache::{CacheStats, ChunkReadCache};
use super::gc::{OrphanObject, ReconcileReport};
use super::pack::{read_verified_chunk, verify_pack_bytes};
use super::remote::{ObjectMeta, PutOpts, RemoteHealth, RemoteStore};
use super::remote_object::{
    REMOTE_FOOTER_LEN, encode_remote_object_with_index, parse_remote_footer,
    parse_remote_object_key, remote_dataset_prefix, remote_object_key,
};
use super::tier::{LocalTier, PackBackend};

/// Result of [`RemoteBridge::drain_sealed_packs`].
#[derive(Debug, Default)]
pub struct SealedDrain {
    /// Packs uploaded and verified, not yet in the catalog. Commit them even if the drain stopped
    /// early, or the next one uploads them again.
    pub packs: Vec<DrainedPack>,
    /// Live chunks that are in neither the catalog nor `packs`. While there are any, nothing at or
    /// above the LSN being drained may be acknowledged as remote-durable.
    pub blocked: BTreeSet<ChunkAddress>,
    /// Why the drain stopped before it had tried everything, such as an outage. If `None`, no
    /// `blocked` chunk has a verified copy.
    pub interrupted: Option<Error>,
}

/// Most chunks in one pack the drain or compaction builds, and in one local pack the drain uploads as
/// it is. Keeps the catalog entry of a pack (44 bytes per chunk) well inside one journal record.
pub const MAX_PACK_CHUNKS: usize = 1 << 17;

/// Pack ids tried for one set of copies before the drain gives up. The ids are not given back, so the
/// next drain goes on from there.
const MAX_ID_ATTEMPTS: usize = 64;

/// How far listed remote objects may move the next pack id at once. An object with an id near the end
/// of the id space, which anyone with access to the bucket can create, must not use that space up.
const MAX_ID_SKIP: u64 = 1 << 32;

fn pack_is_intact(pack_bytes: &[u8], dataset_id: DatasetId, pack_id: u64) -> bool {
    verify_pack_bytes(pack_bytes, Some(dataset_id)).is_ok_and(|(hdr, _, idx)| {
        hdr.pack_id == pack_id
            && idx
                .keys()
                .all(|&addr| read_verified_chunk(pack_bytes, &idx, addr).is_ok())
    })
}

impl SealedDrain {
    fn add(&mut self, pack: DrainedPack) {
        for (addr, _, _) in &pack.chunks {
            self.blocked.remove(addr);
        }
        self.packs.push(pack);
    }
}

/// Default cooldown before probing a remote store after transitioning offline.
pub const DEFAULT_OFFLINE_COOLDOWN: Duration = Duration::from_secs(5);

#[derive(Debug)]
struct HealthState {
    failures: u32,
    threshold: u32,
    offline_since: Option<MonoInstant>,
    cooldown: Duration,
}

/// Clock-driven health gate implementing offline mode (`TM-PA-03`, `WP-2.2a`).
#[derive(Debug)]
pub struct HealthGate {
    clock: Arc<dyn Clock>,
    state: Mutex<HealthState>,
}

impl HealthGate {
    /// Creates a healthy gate that opens (goes offline) after `threshold` consecutive failures and
    /// retries after `cooldown`.
    #[must_use]
    pub fn new(clock: Arc<dyn Clock>, threshold: u32, cooldown: Duration) -> Self {
        Self {
            clock,
            state: Mutex::new(HealthState {
                failures: 0,
                threshold: threshold.max(1),
                offline_since: None,
                cooldown,
            }),
        }
    }

    /// Returns whether a remote operation may be attempted right now.
    #[must_use]
    pub fn allow_request(&self) -> bool {
        let Ok(s) = self.state.lock() else {
            return false;
        };
        match s.offline_since {
            None => true,
            Some(since) => self.clock.monotonic().saturating_duration_since(since) >= s.cooldown,
        }
    }

    /// Records a successful remote round-trip, restoring `Healthy` state.
    pub fn record_success(&self) {
        if let Ok(mut s) = self.state.lock() {
            s.failures = 0;
            s.offline_since = None;
        }
    }

    /// Records a transient remote failure, tripping offline mode once `threshold` is reached.
    pub fn record_failure(&self) {
        if let Ok(mut s) = self.state.lock() {
            s.failures = s.failures.saturating_add(1);
            if s.failures >= s.threshold {
                s.offline_since = Some(self.clock.monotonic());
            }
        }
    }

    /// Current coarse health state.
    #[must_use]
    pub fn status(&self) -> RemoteHealth {
        let Ok(s) = self.state.lock() else {
            return RemoteHealth::Unavailable;
        };
        if s.offline_since.is_some() {
            RemoteHealth::Unavailable
        } else if s.failures > 0 {
            RemoteHealth::Degraded
        } else {
            RemoteHealth::Healthy
        }
    }
}

/// Verified chunk location inside a committed remote `NFRO` pack object.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RemoteChunkEntry {
    /// Owning pack id.
    pub pack_id: u64,
    /// Byte offset inside the remote `NFRO` object.
    pub offset: u64,
    /// Exact byte length of the `NFCE` envelope.
    pub length: u32,
}

/// Verified remote pack summary committed to local metadata (`O ‖ pack_id`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DrainedPack {
    /// Monotonic pack identifier.
    pub pack_id: u64,
    /// Byte length of the inner `NFPK` pack bytes (excluding the 104-byte `NFRO` footer).
    pub pack_len: u64,
    /// `BLAKE3-256(pack_bytes)` committed for rollback verification (`TM-RP-02`).
    pub pack_hash: [u8; 32],
    /// Remote store ETag / version marker.
    pub etag: String,
    /// Chunk spans indexed by this pack.
    pub chunks: Vec<(ChunkAddress, u64, u32)>,
}

#[derive(Debug, Default)]
struct CatalogState {
    packs: BTreeMap<u64, DrainedPack>,
    chunks: BTreeMap<ChunkAddress, RemoteChunkEntry>,
}

/// In-memory catalog of verified remote `NFRO` packs loaded from metadata prefix `O`.
#[derive(Debug, Default)]
pub struct RemoteCatalog {
    state: Mutex<CatalogState>,
}

impl RemoteCatalog {
    /// Creates an empty remote catalog.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Replaces the entire catalog from persisted metadata entries at open.
    ///
    /// # Errors
    ///
    /// Lock poison errors.
    pub fn load(&self, packs: Vec<DrainedPack>) -> Result<()> {
        let mut s = self
            .state
            .lock()
            .map_err(|_| Error::new(ErrorKind::Io, "RemoteCatalog lock poisoned"))?;
        s.packs.clear();
        s.chunks.clear();
        for p in packs {
            Self::insert_inner(&mut s, p);
        }
        Ok(())
    }

    /// Records one verified drained pack.
    ///
    /// # Errors
    ///
    /// Lock poison errors.
    pub fn insert(&self, pack: DrainedPack) -> Result<()> {
        let mut s = self
            .state
            .lock()
            .map_err(|_| Error::new(ErrorKind::Io, "RemoteCatalog lock poisoned"))?;
        Self::insert_inner(&mut s, pack);
        Ok(())
    }

    fn insert_inner(s: &mut CatalogState, pack: DrainedPack) {
        let pid = pack.pack_id;
        for &(addr, offset, length) in &pack.chunks {
            s.chunks.insert(
                addr,
                RemoteChunkEntry {
                    pack_id: pid,
                    offset,
                    length,
                },
            );
        }
        s.packs.insert(pid, pack);
    }

    /// Returns whether `pack_id` is already recorded as verified on the remote tier.
    ///
    /// # Errors
    ///
    /// Lock poison errors.
    pub fn contains_pack(&self, pack_id: u64) -> Result<bool> {
        let s = self
            .state
            .lock()
            .map_err(|_| Error::new(ErrorKind::Io, "RemoteCatalog lock poisoned"))?;
        Ok(s.packs.contains_key(&pack_id))
    }

    /// Looks up a committed remote chunk location.
    ///
    /// # Errors
    ///
    /// Lock poison errors.
    pub fn locate_chunk(&self, addr: ChunkAddress) -> Result<Option<RemoteChunkEntry>> {
        let s = self
            .state
            .lock()
            .map_err(|_| Error::new(ErrorKind::Io, "RemoteCatalog lock poisoned"))?;
        Ok(s.chunks.get(&addr).copied())
    }

    /// Every committed copy of `addr`, the preferred one first.
    ///
    /// # Errors
    ///
    /// Lock poison errors.
    pub fn locate_all(&self, addr: ChunkAddress) -> Result<Vec<RemoteChunkEntry>> {
        let s = self
            .state
            .lock()
            .map_err(|_| Error::new(ErrorKind::Io, "RemoteCatalog lock poisoned"))?;
        let Some(&preferred) = s.chunks.get(&addr) else {
            return Ok(Vec::new());
        };
        let mut out = vec![preferred];
        for (&pack_id, pack) in &s.packs {
            if pack_id == preferred.pack_id {
                continue;
            }
            if let Some(&(_, offset, length)) = pack.chunks.iter().find(|c| c.0 == addr) {
                out.push(RemoteChunkEntry {
                    pack_id,
                    offset,
                    length,
                });
            }
        }
        Ok(out)
    }

    /// Looks up committed metadata for `pack_id`.
    ///
    /// # Errors
    ///
    /// Lock poison errors.
    pub fn get_pack(&self, pack_id: u64) -> Result<Option<DrainedPack>> {
        let s = self
            .state
            .lock()
            .map_err(|_| Error::new(ErrorKind::Io, "RemoteCatalog lock poisoned"))?;
        Ok(s.packs.get(&pack_id).cloned())
    }

    /// Lists all committed pack ids.
    ///
    /// # Errors
    ///
    /// Lock poison errors.
    pub fn pack_ids(&self) -> Result<Vec<u64>> {
        let s = self
            .state
            .lock()
            .map_err(|_| Error::new(ErrorKind::Io, "RemoteCatalog lock poisoned"))?;
        Ok(s.packs.keys().copied().collect())
    }

    /// Returns clones of all committed [`DrainedPack`] records.
    ///
    /// # Errors
    ///
    /// Lock poison errors.
    pub fn all_packs(&self) -> Result<Vec<DrainedPack>> {
        let s = self
            .state
            .lock()
            .map_err(|_| Error::new(ErrorKind::Io, "RemoteCatalog lock poisoned"))?;
        Ok(s.packs.values().cloned().collect())
    }

    /// Returns whether `addr` is indexed inside at least one committed remote pack.
    ///
    /// # Errors
    ///
    /// Lock poison errors.
    pub fn contains_chunk(&self, addr: ChunkAddress) -> Result<bool> {
        let s = self
            .state
            .lock()
            .map_err(|_| Error::new(ErrorKind::Io, "RemoteCatalog lock poisoned"))?;
        Ok(s.chunks.contains_key(&addr))
    }

    /// Atomically applies GC additions and removals and rebuilds the chunk index from surviving
    /// packs so overlapping chunk addresses stay valid (`WP-2.2b`, `INV-7`).
    ///
    /// # Errors
    ///
    /// Lock poison errors.
    pub fn apply_gc(&self, added: Vec<DrainedPack>, removed_pack_ids: &[u64]) -> Result<()> {
        let mut s = self
            .state
            .lock()
            .map_err(|_| Error::new(ErrorKind::Io, "RemoteCatalog lock poisoned"))?;
        for pid in removed_pack_ids {
            s.packs.remove(pid);
        }
        for p in added {
            s.packs.insert(p.pack_id, p);
        }
        let mut rebuilt = BTreeMap::new();
        for (&pid, pack) in &s.packs {
            for &(addr, offset, length) in &pack.chunks {
                rebuilt.insert(
                    addr,
                    RemoteChunkEntry {
                        pack_id: pid,
                        offset,
                        length,
                    },
                );
            }
        }
        s.chunks = rebuilt;
        Ok(())
    }

    /// Clears all in-memory remote catalog entries (used by dataset purge).
    pub fn clear(&self) {
        if let Ok(mut s) = self.state.lock() {
            s.packs.clear();
            s.chunks.clear();
        }
    }
}

/// Configuration for the remote tier attachment.
#[derive(Debug, Clone, Copy)]
pub struct RemoteTierConfig {
    /// Bounded read-cache size in bytes.
    pub cache_bytes: u64,
    /// Maximum sequential lookahead chunks to prefetch.
    pub prefetch_chunks: usize,
    /// Whether remote reads best-effort hydrate fetched chunks into `LocalTier`.
    pub hydrate_local: bool,
    /// Consecutive remote failures before entering offline mode.
    pub offline_threshold: u32,
    /// Cooldown before probing again while offline.
    pub offline_cooldown: Duration,
}

impl Default for RemoteTierConfig {
    fn default() -> Self {
        Self {
            cache_bytes: 32 << 20,
            prefetch_chunks: 4,
            hydrate_local: false,
            offline_threshold: 1,
            offline_cooldown: DEFAULT_OFFLINE_COOLDOWN,
        }
    }
}

/// Coordinates a [`RemoteStore`] with [`HealthGate`], [`RemoteCatalog`], and [`ChunkReadCache`].
pub struct RemoteBridge {
    pub(super) store: Arc<dyn RemoteStore>,
    pub(super) health: HealthGate,
    pub(super) catalog: RemoteCatalog,
    pub(super) cache: ChunkReadCache,
    hydrate_local: bool,
    remote_op_lock: Arc<Mutex<()>>,
}

impl std::fmt::Debug for RemoteBridge {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("RemoteBridge")
            .field("health", &self.health.status())
            .field("cache", &self.cache.stats())
            .field("hydrate_local", &self.hydrate_local)
            .finish_non_exhaustive()
    }
}

impl RemoteBridge {
    /// Creates a new remote bridge.
    #[must_use]
    pub fn new(store: Arc<dyn RemoteStore>, clock: Arc<dyn Clock>, cfg: RemoteTierConfig) -> Self {
        Self {
            store,
            health: HealthGate::new(clock, cfg.offline_threshold, cfg.offline_cooldown),
            catalog: RemoteCatalog::new(),
            cache: ChunkReadCache::new(cfg.cache_bytes, cfg.prefetch_chunks),
            hydrate_local: cfg.hydrate_local,
            remote_op_lock: Arc::new(Mutex::new(())),
        }
    }

    /// Attaches a shared per-remote serialization mutex across datasets sharing one backend
    /// (`WP-2.2b`).
    #[must_use]
    pub fn with_remote_lock(mut self, lock: Arc<Mutex<()>>) -> Self {
        self.remote_op_lock = lock;
        self
    }

    /// Acquires the per-remote serialization lock for GC, drain, reconcile, or purge (`WP-2.2b`).
    ///
    /// # Errors
    ///
    /// Lock poison errors.
    pub fn lock_remote_ops(&self) -> Result<MutexGuard<'_, ()>> {
        self.remote_op_lock
            .lock()
            .map_err(|_| Error::new(ErrorKind::Io, "RemoteBridge remote_op_lock poisoned"))
    }

    /// Loads persisted remote pack metadata from the metadata engine at open.
    ///
    /// # Errors
    ///
    /// Lock poison errors.
    pub fn load_catalog(&self, packs: Vec<DrainedPack>) -> Result<()> {
        self.catalog.load(packs)
    }

    /// Records verified remote packs into the in-memory catalog strictly AFTER they have been
    /// durably logged and committed in `Record::RemoteCommit` (`INV-5`).
    ///
    /// # Errors
    ///
    /// Lock poison errors.
    pub fn commit_catalog(&self, packs: Vec<DrainedPack>) -> Result<()> {
        let mut s = self
            .catalog
            .state
            .lock()
            .map_err(|_| Error::new(ErrorKind::Io, "RemoteCatalog lock poisoned"))?;
        for p in packs {
            RemoteCatalog::insert_inner(&mut s, p);
        }
        Ok(())
    }

    /// Current health status gated by [`HealthGate`] (allows half-open cooldown probes per
    /// `TM-PA-03`).
    #[must_use]
    pub fn is_available(&self) -> bool {
        self.health.allow_request()
    }

    /// Access to the read cache (for tests and stats).
    #[must_use]
    pub const fn cache(&self) -> &ChunkReadCache {
        &self.cache
    }

    /// Access to the remote catalog (for tests and verification).
    #[must_use]
    pub const fn catalog(&self) -> &RemoteCatalog {
        &self.catalog
    }

    /// Snapshot of cache counters.
    #[must_use]
    pub fn cache_stats(&self) -> CacheStats {
        self.cache.stats()
    }

    /// Uploads and `INV-5`-verifies one `NFPK` pack as an `NFRO` remote object without mutating
    /// [`RemoteCatalog`]. The caller MUST durably commit `Record::RemoteCommit` or
    /// `Record::RemoteGc` before calling [`Self::commit_catalog`] / `apply_gc`.
    ///
    /// # Errors
    ///
    /// `Unavailable` if offline or transient backend failure; `AlreadyExists` if a different object
    /// has this id (see [`Self::skip_taken_pack_ids`]); `Corrupt` on verification mismatch, including
    /// a damaged chunk in `pack_bytes` (nothing is uploaded then).
    pub fn upload_and_verify_pack(
        &self,
        dataset_id: DatasetId,
        pack_id: u64,
        pack_bytes: &[u8],
    ) -> Result<DrainedPack> {
        self.try_upload_pack(dataset_id, pack_id, pack_bytes, false)?
            .ok_or_else(|| {
                Error::new(
                    ErrorKind::AlreadyExists,
                    "a different remote object already uses this pack id",
                )
            })
    }

    /// Records an outage in the health gate and passes `res` on.
    pub(super) fn observe<T>(&self, res: Result<T>) -> Result<T> {
        if matches!(&res, Err(e) if e.kind() == ErrorKind::Unavailable) {
            self.health.record_failure();
        }
        res
    }

    /// Uploads and verifies one pack. `Ok(None)` means that an object with this id already exists
    /// and holds something else: it is left alone, because it may be the only copy of that, and
    /// the caller must take another id.
    ///
    /// The whole object is read back and compared if `full` is set, or if the object was there
    /// already: its size and footer say nothing about its body.
    ///
    /// # Errors
    ///
    /// As [`Self::upload_and_verify_pack`].
    pub(super) fn try_upload_pack(
        &self,
        dataset_id: DatasetId,
        pack_id: u64,
        pack_bytes: &[u8],
        full: bool,
    ) -> Result<Option<DrainedPack>> {
        if !self.health.allow_request() {
            return Err(Error::new(
                ErrorKind::Unavailable,
                "remote tier offline; upload deferred",
            ));
        }
        let pack_len = pack_bytes.len() as u64;
        let (nfro, pack_hash, idx) =
            encode_remote_object_with_index(dataset_id, pack_id, pack_bytes)?;
        // INV-5/INV-6: framing checks say nothing about chunk bodies. Verify every chunk before the
        // upload, or rot in the local pack would be hashed into `pack_hash` and acknowledged.
        for &addr in idx.keys() {
            read_verified_chunk(pack_bytes, &idx, addr)?;
        }
        let key = remote_object_key(dataset_id, pack_id);

        let put = self.observe(self.store.put_object(
            &key,
            &nfro,
            PutOpts {
                if_not_exists: true,
            },
        ));
        let existed = match put {
            Ok(_receipt) => false,
            // Retry after a lost acknowledgement, or a foreign object: verification tells.
            Err(e) if e.kind() == ErrorKind::AlreadyExists => true,
            Err(e) => return Err(e),
        };

        // INV-5: post-upload verification (HEAD exact size + readback).
        let head: ObjectMeta = self.observe(self.store.head_object(&key))?;
        if head.size != nfro.len() as u64 {
            if existed {
                return Ok(None);
            }
            return Err(Error::new(
                ErrorKind::Corrupt,
                "remote object size after upload disagrees with expected NFRO length (INV-5)",
            ));
        }
        if full || existed {
            let mut same = self.observe(self.store.get_object(&key))? == nfro;
            if !same {
                // Rule out a transient bad read.
                same = self.observe(self.store.get_object(&key))? == nfro;
            }
            if !same {
                if existed {
                    return Ok(None);
                }
                return Err(Error::new(
                    ErrorKind::Corrupt,
                    "remote object does not read back as uploaded (INV-5)",
                ));
            }
        } else {
            let footer_bytes =
                self.observe(self.store.get_range(&key, pack_len, REMOTE_FOOTER_LEN))?;
            let rf = parse_remote_footer(&footer_bytes)?;
            if rf.dataset_id != dataset_id
                || rf.pack_id != pack_id
                || rf.pack_len != pack_len
                || !ct_eq(&rf.pack_hash, &pack_hash)
            {
                return Err(Error::new(
                    ErrorKind::Corrupt,
                    "remote object footer verification failed after upload (INV-5/TM-RP-02)",
                ));
            }
        }

        let chunks = idx
            .into_iter()
            .map(|(addr, span)| (addr, span.offset, span.length))
            .collect();
        self.health.record_success();
        Ok(Some(DrainedPack {
            pack_id,
            pack_len,
            pack_hash,
            etag: head.etag,
            chunks,
        }))
    }

    /// Uploads every chunk of `live` that is not yet in the [`RemoteCatalog`], as whole sealed packs.
    ///
    /// Coverage is judged by chunk address, never by pack id: only the catalog says what the remote
    /// holds (`INV-5`). Each upload is verified (`HEAD` size and `NFRO` footer, or the whole object if
    /// it was there already) before the pack is returned. A pack that is damaged, holds more than
    /// [`MAX_PACK_CHUNKS`], or whose id a different remote object already uses, is not uploaded; its
    /// readable missing chunks are copied into new packs that are. Those exist only remotely: the
    /// drain never takes local capacity. Local packs are repaired by
    /// [`Self::repair_local_pack`], not here.
    ///
    /// A failure after the start is returned in [`SealedDrain::interrupted`], together with what was
    /// uploaded before it.
    ///
    /// # Errors
    ///
    /// Lock poison errors.
    pub fn drain_sealed_packs<B: PackBackend>(
        &self,
        local: &LocalTier<B>,
        dataset_id: DatasetId,
        live: &BTreeSet<ChunkAddress>,
    ) -> Result<SealedDrain> {
        let mut out = SealedDrain::default();
        for &addr in live {
            if !self.catalog.contains_chunk(addr)? {
                out.blocked.insert(addr);
            }
        }
        out.interrupted = self.drain_missing(local, dataset_id, &mut out).err();
        Ok(out)
    }

    /// Moves chunks from `out.blocked` to `out.packs`, one verified pack at a time.
    fn drain_missing<B: PackBackend>(
        &self,
        local: &LocalTier<B>,
        dataset_id: DatasetId,
        out: &mut SealedDrain,
    ) -> Result<()> {
        let mut unfit = Vec::new();
        for summary in local.pack_summaries()? {
            if !summary.chunks.iter().any(|(a, _)| out.blocked.contains(a)) {
                continue;
            }
            let pid = summary.pack_id;
            let intact = match local.read_raw_pack(pid) {
                Ok(bytes)
                    if summary.chunks.len() <= MAX_PACK_CHUNKS
                        && !self.catalog.contains_pack(pid)? =>
                {
                    pack_is_intact(&bytes, dataset_id, pid).then_some(bytes)
                }
                _ => None,
            };
            let uploaded = match intact {
                Some(bytes) => self.try_upload_pack(dataset_id, pid, &bytes, false)?,
                None => None,
            };
            let Some(pack) = uploaded else {
                unfit.push(summary);
                continue;
            };
            // INV-5: do NOT insert into `self.catalog` here — the caller MUST commit these packs
            // via `Record::RemoteCommit` and then call `commit_catalog` so a partial failure can
            // never skip an uncommitted pack on retry.
            out.add(pack);
        }
        for summary in unfit {
            for part in summary.chunks.chunks(MAX_PACK_CHUNKS) {
                let mut copies = BTreeMap::new();
                for &(addr, _) in part {
                    if out.blocked.contains(&addr)
                        && let Ok(Some(env)) = local.get_chunk_if_present(addr)
                    {
                        copies.insert(addr, env);
                    }
                }
                if !copies.is_empty() {
                    out.add(self.upload_copies(local, dataset_id, &copies, false)?);
                }
            }
        }
        for &addr in &out.blocked {
            if local.is_pending(addr)? {
                return Err(Error::new(
                    ErrorKind::Unavailable,
                    "a live chunk is not sealed yet; sync and drain again",
                ));
            }
        }
        Ok(())
    }

    /// Uploads envelopes as a new pack that is not stored locally, under the first id that is free.
    /// `full` as in [`Self::try_upload_pack`].
    pub(super) fn upload_copies<B: PackBackend>(
        &self,
        local: &LocalTier<B>,
        dataset_id: DatasetId,
        envelopes: &BTreeMap<ChunkAddress, Vec<u8>>,
        full: bool,
    ) -> Result<DrainedPack> {
        for attempt in 0..MAX_ID_ATTEMPTS {
            let pid = local.reserve_pack_id()?;
            let (bytes, _) = local.build_pack(pid, envelopes)?;
            if let Some(pack) = self.try_upload_pack(dataset_id, pid, &bytes, full)? {
                return Ok(pack);
            }
            if attempt == 0 {
                self.skip_taken_pack_ids(local, dataset_id)?;
            }
        }
        Err(Error::new(
            ErrorKind::Unavailable,
            "remote objects unknown to the catalog occupy the next pack ids",
        ))
    }

    /// Makes later local pack ids greater than those of the remote objects listed for `dataset_id`,
    /// committed or not. Objects left by crashes before a commit would otherwise be hit one by one.
    ///
    /// # Errors
    ///
    /// `Unavailable` if the remote tier is offline; other listing errors; lock poison errors.
    pub fn skip_taken_pack_ids<B: PackBackend>(
        &self,
        local: &LocalTier<B>,
        dataset_id: DatasetId,
    ) -> Result<()> {
        const PAGE: usize = 1024;
        if !self.health.allow_request() {
            return Err(Error::new(
                ErrorKind::Unavailable,
                "remote tier offline; cannot list pack ids",
            ));
        }
        let limit = local.reserve_pack_id()?.saturating_add(MAX_ID_SKIP);
        let prefix = remote_dataset_prefix(dataset_id);
        let mut max = None;
        let mut after: Option<String> = None;
        loop {
            let page = self.observe(self.store.list_objects(&prefix, after.as_deref(), PAGE))?;
            for meta in &page {
                let id = parse_remote_object_key(dataset_id, &meta.key);
                max = max.max(id.filter(|&id| id < limit));
            }
            let last = page.last().map(|m| m.key.clone());
            if last.is_none() || last == after {
                break;
            }
            after = last;
        }
        self.health.record_success();
        max.map_or(Ok(()), |id| local.reserve_pack_ids_through(id))
    }

    /// Fetches one chunk envelope from `cache`, `local`, or `remote` (ranged read + `INV-6`
    /// BLAKE3 verification + optional local hydration + sequential prefetch). A damaged copy falls
    /// through to the next one.
    ///
    /// # Errors
    ///
    /// `Unavailable` if the chunk is non-local and the remote tier is offline; `Corrupt` if
    /// missing everywhere or failing `BLAKE3(envelope) == address` (`INV-6`/`TM-RP-02`).
    pub fn get_chunk<B: PackBackend>(
        &self,
        local: &LocalTier<B>,
        dataset_id: DatasetId,
        addr: ChunkAddress,
        prefetch_addrs: &[ChunkAddress],
    ) -> Result<Vec<u8>> {
        if let Some(cached) = self.cached_verified(addr) {
            self.prefetch_best_effort(local, dataset_id, prefetch_addrs);
            return Ok(cached);
        }
        match local.get_chunk_if_present(addr) {
            Ok(Some(env)) => return Ok(env),
            Ok(None) => {}
            // A damaged local copy is not the end: a verified remote copy can still serve the read.
            Err(e) => {
                if !self.catalog.contains_chunk(addr)? {
                    return Err(e);
                }
            }
        }
        let env = self.fetch_remote_verified(dataset_id, addr)?;
        self.cache.insert(addr, env.clone());
        if self.hydrate_local {
            // Best-effort hydration: never fail a read if LocalTier is full.
            let _ = local.stage_chunk(env.clone());
        }
        self.prefetch_best_effort(local, dataset_id, prefetch_addrs);
        Ok(env)
    }

    /// The cached envelope of `addr` if it still matches its address; a damaged one is evicted.
    pub(super) fn cached_verified(&self, addr: ChunkAddress) -> Option<Vec<u8>> {
        let cached = self.cache.get(addr)?;
        if ct_eq(chunk_address(&cached).as_bytes(), addr.as_bytes()) {
            return Some(cached);
        }
        self.cache.evict(addr);
        None
    }

    /// Fetches and verifies one chunk envelope by BLAKE3 content address (`INV-6`). If the copy in
    /// one pack is damaged or missing, the other packs that list the address are tried.
    ///
    /// Note: byte-range reads verify `env.len() == len` and `BLAKE3(envelope) == addr` (blocking
    /// bit-flips, truncation, and wrong-chunk substitution) without incurring an extra `HEAD`
    /// round-trip per chunk. Full pack-level `NFRO` rollback checks (`dataset_id`, `pack_id`,
    /// `pack_len`, `pack_hash`, `etag`) are enforced by [`Self::verify_remote_pack`] (`TM-RP-02`).
    pub(super) fn fetch_remote_verified(
        &self,
        dataset_id: DatasetId,
        addr: ChunkAddress,
    ) -> Result<Vec<u8>> {
        let loc = self.catalog.locate_chunk(addr)?.ok_or_else(|| {
            Error::new(
                ErrorKind::Corrupt,
                "referenced chunk missing from both local tier and remote catalog (INV-3/INV-6)",
            )
        })?;
        let first = match self.fetch_remote_at(dataset_id, addr, loc) {
            Err(e) if e.kind() == ErrorKind::Corrupt => e,
            res => return res,
        };
        for other in self.catalog.locate_all(addr)? {
            if other == loc {
                continue;
            }
            match self.fetch_remote_at(dataset_id, addr, other) {
                Err(e) if e.kind() == ErrorKind::Corrupt => {}
                res => return res,
            }
        }
        Err(first)
    }

    /// Fetches the copy of `addr` at `loc` and verifies it. `Corrupt` covers a missing object.
    pub(super) fn fetch_remote_at(
        &self,
        dataset_id: DatasetId,
        addr: ChunkAddress,
        loc: RemoteChunkEntry,
    ) -> Result<Vec<u8>> {
        if !self.health.allow_request() {
            return Err(Error::new(
                ErrorKind::Unavailable,
                "remote tier offline; non-local chunk unavailable",
            ));
        }
        let key = remote_object_key(dataset_id, loc.pack_id);
        let len = usize::try_from(loc.length)
            .map_err(|_| Error::new(ErrorKind::Corrupt, "remote chunk length overflows usize"))?;
        let env = match self.store.get_range(&key, loc.offset, len) {
            Ok(b) => b,
            Err(e) if e.kind() == ErrorKind::Unavailable => {
                self.health.record_failure();
                return Err(e);
            }
            Err(e) if e.kind() == ErrorKind::NotFound => {
                return Err(Error::new(
                    ErrorKind::Corrupt,
                    "remote pack object backing referenced chunk disappeared",
                ));
            }
            // A refusal (expired credentials, missing rights) says nothing about the data. Report an
            // outage, so that it cannot be mistaken for a local error that fails the dataset.
            Err(e)
                if matches!(
                    e.kind(),
                    ErrorKind::PermissionDenied | ErrorKind::Unsupported
                ) =>
            {
                return Err(Error::new(
                    ErrorKind::Unavailable,
                    format!("remote tier refused the read: {e}"),
                ));
            }
            Err(e) => return Err(e),
        };
        if env.len() != len {
            return Err(Error::new(
                ErrorKind::Corrupt,
                "remote chunk ranged read returned wrong length",
            ));
        }
        if !ct_eq(chunk_address(&env).as_bytes(), addr.as_bytes()) {
            return Err(Error::new(
                ErrorKind::Corrupt,
                "remote chunk envelope BLAKE3 digest mismatch (INV-6/TM-RP-02)",
            ));
        }
        self.health.record_success();
        Ok(env)
    }

    fn prefetch_best_effort<B: PackBackend>(
        &self,
        local: &LocalTier<B>,
        dataset_id: DatasetId,
        addrs: &[ChunkAddress],
    ) {
        for &paddr in addrs {
            if self.cache.contains(paddr) || local.has_chunk(paddr) {
                continue;
            }
            if let Ok(env) = self.fetch_remote_verified(dataset_id, paddr) {
                self.cache.insert_prefetch(paddr, env);
            } else {
                break;
            }
        }
    }

    /// Explicit rollback detector (`TM-RP-02`): verifies remote `HEAD` size/ETag and `NFRO`
    /// footer `pack_hash` against the committed [`RemoteCatalog`] record.
    ///
    /// # Errors
    ///
    /// `Corrupt` on any mismatch or rollback; `Unavailable` if offline; `NotFound` if pack not in catalog.
    pub fn verify_remote_pack(&self, dataset_id: DatasetId, pack_id: u64) -> Result<()> {
        let meta = self
            .catalog
            .get_pack(pack_id)?
            .ok_or_else(|| Error::new(ErrorKind::NotFound, "pack not present in remote catalog"))?;
        if !self.health.allow_request() {
            return Err(Error::new(
                ErrorKind::Unavailable,
                "remote tier offline; cannot verify pack",
            ));
        }
        let key = remote_object_key(dataset_id, pack_id);
        let head = match self.store.head_object(&key) {
            Ok(h) => h,
            Err(e) if e.kind() == ErrorKind::Unavailable => {
                self.health.record_failure();
                return Err(e);
            }
            Err(e) if e.kind() == ErrorKind::NotFound => {
                return Err(Error::new(
                    ErrorKind::Corrupt,
                    "committed remote pack disappeared (TM-RP-02)",
                ));
            }
            Err(e) => return Err(e),
        };
        let expected_size = meta
            .pack_len
            .checked_add(REMOTE_FOOTER_LEN as u64)
            .ok_or_else(|| Error::new(ErrorKind::Corrupt, "expected NFRO size overflows u64"))?;
        if head.size != expected_size {
            return Err(Error::new(
                ErrorKind::Corrupt,
                "remote pack size changed (TM-RP-02 rollback/tamper)",
            ));
        }
        if head.etag != meta.etag {
            return Err(Error::new(
                ErrorKind::Corrupt,
                "remote pack ETag changed (TM-RP-02 rollback/tamper)",
            ));
        }
        let footer_bytes = match self.store.get_range(&key, meta.pack_len, REMOTE_FOOTER_LEN) {
            Ok(b) => b,
            Err(e) if e.kind() == ErrorKind::Unavailable => {
                self.health.record_failure();
                return Err(e);
            }
            Err(e) => return Err(e),
        };
        let rf = parse_remote_footer(&footer_bytes)?;
        if rf.dataset_id != dataset_id
            || rf.pack_id != pack_id
            || rf.pack_len != meta.pack_len
            || !ct_eq(&rf.pack_hash, &meta.pack_hash)
        {
            return Err(Error::new(
                ErrorKind::Corrupt,
                "remote pack NFRO footer rollback mismatch (TM-RP-02)",
            ));
        }
        self.health.record_success();
        Ok(())
    }

    /// Reconciles remote objects under `packs/<ds_hex>/` against the committed [`RemoteCatalog`]
    /// (`WP-2.2b`). Unrecognized keys are reported and left untouched; missing committed packs are
    /// surfaced explicitly and never silently deleted.
    ///
    /// # Errors
    ///
    /// `Unavailable` if offline or transient listing failure; `Io` on backend failure.
    pub fn reconcile(
        &self,
        dataset_id: DatasetId,
        pinned_packs: &BTreeSet<u64>,
    ) -> Result<ReconcileReport> {
        if !self.health.allow_request() {
            return Err(Error::new(
                ErrorKind::Unavailable,
                "remote tier offline; reconcile deferred",
            ));
        }
        let prefix = remote_dataset_prefix(dataset_id);
        let committed: BTreeSet<u64> = self.catalog.pack_ids()?.into_iter().collect();
        let mut seen_committed = BTreeSet::new();
        let mut orphans = Vec::new();
        let mut unrecognized_keys = Vec::new();
        let mut after: Option<String> = None;
        const PAGE: usize = 1024;
        loop {
            let page = match self.store.list_objects(&prefix, after.as_deref(), PAGE) {
                Ok(p) => p,
                Err(e) if e.kind() == ErrorKind::Unavailable => {
                    self.health.record_failure();
                    return Err(e);
                }
                Err(e) => return Err(e),
            };
            let page_len = page.len();
            let last_key = page.last().map(|m| m.key.clone());
            for meta in page {
                if let Some(pid) = parse_remote_object_key(dataset_id, &meta.key) {
                    if committed.contains(&pid) {
                        seen_committed.insert(pid);
                    } else if !pinned_packs.contains(&pid) {
                        orphans.push(OrphanObject {
                            key: meta.key,
                            size: meta.size,
                        });
                    }
                } else {
                    unrecognized_keys.push(meta.key);
                }
            }
            if page_len == 0 || last_key.is_none() || last_key == after {
                break;
            }
            after = last_key;
        }
        let missing_committed_packs: Vec<u64> =
            committed.difference(&seen_committed).copied().collect();
        self.health.record_success();
        Ok(ReconcileReport {
            orphans,
            missing_committed_packs,
            unrecognized_keys,
        })
    }

    /// Deletes superseded or swept remote pack objects (`WP-2.2b`). Callers MUST durably commit
    /// `Record::RemoteGc` removing these pack ids BEFORE calling this method (`INV-7`).
    ///
    /// # Errors
    ///
    /// `Unavailable` if offline or transient delete failure; `Io` on backend failure.
    pub fn delete_packs(&self, dataset_id: DatasetId, pack_ids: &[u64]) -> Result<usize> {
        if pack_ids.is_empty() {
            return Ok(0);
        }
        if !self.health.allow_request() {
            return Err(Error::new(
                ErrorKind::Unavailable,
                "remote tier offline; remote pack delete deferred",
            ));
        }
        let mut deleted = 0usize;
        for &pid in pack_ids {
            let key = remote_object_key(dataset_id, pid);
            match self.store.delete_object(&key) {
                Ok(()) => deleted += 1,
                Err(e) if e.kind() == ErrorKind::Unavailable => {
                    self.health.record_failure();
                    return Err(e);
                }
                Err(e) => return Err(e),
            }
        }
        self.health.record_success();
        Ok(deleted)
    }

    /// Deletes orphan remote object keys identified by [`Self::reconcile`] (`WP-2.2b`).
    ///
    /// # Errors
    ///
    /// `Unavailable` if offline or transient delete failure; `Io` on backend failure.
    pub fn delete_orphan_keys(&self, keys: &[String]) -> Result<usize> {
        if keys.is_empty() {
            return Ok(0);
        }
        if !self.health.allow_request() {
            return Err(Error::new(
                ErrorKind::Unavailable,
                "remote tier offline; orphan reclaim deferred",
            ));
        }
        let mut deleted = 0usize;
        for key in keys {
            match self.store.delete_object(key) {
                Ok(()) => deleted += 1,
                Err(e) if e.kind() == ErrorKind::Unavailable => {
                    self.health.record_failure();
                    return Err(e);
                }
                Err(e) => return Err(e),
            }
        }
        self.health.record_success();
        Ok(deleted)
    }

    /// Removes all remote objects scoped under `packs/<ds_hex>/` and clears in-memory catalog and
    /// cache state (`WP-2.2b` dataset purge, `TM-XT-02`).
    ///
    /// # Errors
    ///
    /// `Unavailable` if offline or transient backend failure; `Io` on backend failure.
    pub fn purge_dataset(&self, dataset_id: DatasetId) -> Result<usize> {
        if !self.health.allow_request() {
            return Err(Error::new(
                ErrorKind::Unavailable,
                "remote tier offline; cannot purge dataset remote objects",
            ));
        }
        let prefix = remote_dataset_prefix(dataset_id);
        let mut keys = Vec::new();
        let mut after: Option<String> = None;
        const PAGE: usize = 1024;
        loop {
            let page = match self.store.list_objects(&prefix, after.as_deref(), PAGE) {
                Ok(p) => p,
                Err(e) if e.kind() == ErrorKind::Unavailable => {
                    self.health.record_failure();
                    return Err(e);
                }
                Err(e) => return Err(e),
            };
            let page_len = page.len();
            let last_key = page.last().map(|m| m.key.clone());
            keys.extend(page.into_iter().map(|m| m.key));
            if page_len == 0 || last_key.is_none() || last_key == after {
                break;
            }
            after = last_key;
        }
        let mut deleted = 0usize;
        for key in &keys {
            match self.store.delete_object(key) {
                Ok(()) => deleted += 1,
                Err(e) if e.kind() == ErrorKind::Unavailable => {
                    self.health.record_failure();
                    return Err(e);
                }
                Err(e) => return Err(e),
            }
        }
        self.catalog.clear();
        self.cache.clear();
        self.health.record_success();
        Ok(deleted)
    }
}
