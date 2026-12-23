// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Mohamed-DN and NeroFS contributors
// Additional permission under AGPL-3.0 section 7: NeroFS Plugin Exception 1.0 (LICENSE-EXCEPTION.md)

//! Remote tier orchestration: `HealthGate` offline mode, `RemoteCatalog`, drain pipeline with
//! post-upload verification (`INV-5`), rollback checking (`TM-RP-02`), ranged reads with `INV-6`
//! verification, optional local hydration, and sequential prefetch (`WP-2.2a`).

use std::collections::{BTreeMap, BTreeSet};
use std::sync::{Arc, Condvar, Mutex, PoisonError};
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
use super::tier::{LocalPackSummary, LocalTier, PackBackend};

/// Most chunks in one pack the drain or compaction builds, and in one local pack the drain uploads as
/// it is. Keeps the catalog entry of a pack (44 bytes per chunk) well inside one journal record.
pub const MAX_PACK_CHUNKS: usize = 1 << 17;

/// Longest ETag that can be recorded; `nerofs-metadata` has the same limit.
pub const MAX_ETAG_LEN: usize = 256;

/// Pack ids tried for one set of copies before the drain gives up. The ids are not given back, so the
/// next drain goes on from there.
const MAX_ID_ATTEMPTS: usize = 64;

fn pack_is_intact(pack_bytes: &[u8], dataset_id: DatasetId, pack_id: u64) -> bool {
    verify_pack_bytes(pack_bytes, Some(dataset_id)).is_ok_and(|(hdr, _, idx)| {
        hdr.pack_id == pack_id
            && idx
                .keys()
                .all(|&addr| read_verified_chunk(pack_bytes, &idx, addr).is_ok())
    })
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

impl CatalogState {
    fn rebuild_chunks(&mut self) {
        self.chunks.clear();
        for (&pack_id, pack) in &self.packs {
            for &(addr, offset, length) in &pack.chunks {
                let entry = RemoteChunkEntry {
                    pack_id,
                    offset,
                    length,
                };
                self.chunks.insert(addr, entry);
            }
        }
    }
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
        if let Some(old) = s.packs.get_mut(&pid) {
            // The places of the old content are wrong now, and another pack may have its chunks.
            *old = pack;
            s.rebuild_chunks();
            return;
        }
        for &(addr, offset, length) in &pack.chunks {
            // The newest pack serves a chunk, in whatever order the packs come: an older one may be
            // missing in the store.
            if s.chunks.get(&addr).is_some_and(|c| c.pack_id > pid) {
                continue;
            }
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

    /// The preferred copy of `addr`, or one in a pack outside `tried` once that one was tried.
    fn locate_untried(
        &self,
        addr: ChunkAddress,
        tried: &BTreeSet<u64>,
    ) -> Result<Option<RemoteChunkEntry>> {
        if tried.is_empty() {
            return self.locate_chunk(addr);
        }
        let copies = self.locate_all(addr)?;
        Ok(copies.into_iter().find(|c| !tried.contains(&c.pack_id)))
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

    /// Bytes of the packs that are committed to the store, without the small footer of each object.
    ///
    /// # Errors
    ///
    /// Lock poison errors.
    pub fn stored_bytes(&self) -> Result<u64> {
        let s = self
            .state
            .lock()
            .map_err(|_| Error::new(ErrorKind::Io, "RemoteCatalog lock poisoned"))?;
        let sizes = s.packs.values().map(|p| p.pack_len);
        Ok(sizes.fold(0, u64::saturating_add))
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

    /// Whether a committed remote pack holds one of the chunks of `pack`.
    fn overlaps(&self, pack: &LocalPackSummary) -> Result<bool> {
        let s = self
            .state
            .lock()
            .map_err(|_| Error::new(ErrorKind::Io, "RemoteCatalog lock poisoned"))?;
        Ok(pack.chunks.iter().any(|(a, _)| s.chunks.contains_key(a)))
    }

    /// Leaves in `addrs` only the chunks that no committed remote pack holds.
    fn remove_known(&self, addrs: &mut BTreeSet<ChunkAddress>) -> Result<()> {
        let s = self
            .state
            .lock()
            .map_err(|_| Error::new(ErrorKind::Io, "RemoteCatalog lock poisoned"))?;
        addrs.retain(|addr| !s.chunks.contains_key(addr));
        Ok(())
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
        s.rebuild_chunks();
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

/// Most packs one [`RemoteBridge::drain_sealed_packs`] call returns. Each batch becomes one
/// journal record, which has a limit on packs and on bytes.
pub const DRAIN_BATCH_PACKS: usize = 64;
/// Chunks after which a batch ends (44 bytes each in the record; the journal limit is 16 MiB).
pub const DRAIN_BATCH_CHUNKS: usize = 64 * 1024;
/// Time after which a batch ends, so that what a slow line has uploaded is committed.
const DRAIN_BATCH_TIME: Duration = Duration::from_secs(60);

/// What a drain still has to upload. One value lasts for the whole drain, over all its batches.
#[derive(Debug, Clone, Default)]
pub struct DrainBacklog {
    missing: BTreeSet<ChunkAddress>,
    last_pack: Option<u64>,
}

impl DrainBacklog {
    /// A backlog of these chunks. Those that the store already holds are left out by the first
    /// batch.
    #[must_use]
    pub fn new(live: BTreeSet<ChunkAddress>) -> Self {
        Self {
            missing: live,
            last_pack: None,
        }
    }

    /// Chunks without a verified copy in the store. After the last batch these are the ones that
    /// have no readable local copy either, or whose upload failed.
    #[must_use]
    pub fn missing(&self) -> &BTreeSet<ChunkAddress> {
        &self.missing
    }
}

/// What one [`RemoteBridge::drain_sealed_packs`] call did.
#[derive(Debug)]
pub struct DrainBatch<P = DrainedPack> {
    /// Uploaded and verified packs, not yet in the catalog. The caller commits them also when there
    /// is an `error`.
    pub packs: Vec<P>,
    /// The batch ended at a limit; another call continues.
    pub more: bool,
    /// The first failure. A refused pack is skipped and later packs still go up; when the store is
    /// unavailable the batch ends.
    pub error: Option<Error>,
}

impl<P> Default for DrainBatch<P> {
    fn default() -> Self {
        Self {
            packs: Vec::new(),
            more: false,
            error: None,
        }
    }
}

/// Keys a listing may return beyond the packs the catalog knows, before it is given up: a store
/// must not be able to keep a pass running, or its memory growing, for ever.
const MAX_UNKNOWN_KEYS: usize = 1 << 20;

/// Pages of one listing that may be nearly empty. After those, a page has to bring
/// [`FEW_KEYS`] on average, or a store could make a pass ask a million times.
const SHORT_PAGES: usize = 4096;
const FEW_KEYS: usize = 64;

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
    /// Accept a dataset that is not encrypted: the store then holds readable data (`TM-CX-02`).
    pub allow_plaintext: bool,
}

impl Default for RemoteTierConfig {
    fn default() -> Self {
        Self {
            cache_bytes: 32 << 20,
            prefetch_chunks: 4,
            hydrate_local: false,
            offline_threshold: 1,
            offline_cooldown: DEFAULT_OFFLINE_COOLDOWN,
            allow_plaintext: false,
        }
    }
}

/// Keeps the uploads and collections of datasets that share a store apart. They get it in the order in
/// which they ask: a long upload, which gives it back after each batch and asks again at once, lets
/// the others in. A `Mutex` does not promise that.
#[derive(Debug, Default)]
pub struct RemoteTurns {
    state: Mutex<Turns>,
    changed: Condvar,
}

#[derive(Debug, Default)]
struct Turns {
    /// The number the next one gets.
    next: u64,
    /// The number whose turn it is.
    now: u64,
}

/// The turn of one user of a store; see [`RemoteTurns`].
#[derive(Debug)]
pub struct RemoteTurn<'a>(&'a RemoteTurns);

impl RemoteTurns {
    /// Waits for a turn. A panic during another one does no harm, because this guards no data.
    pub fn take(&self) -> RemoteTurn<'_> {
        let mut turns = self.state.lock().unwrap_or_else(PoisonError::into_inner);
        let mine = turns.next;
        turns.next = turns.next.wrapping_add(1);
        while turns.now != mine {
            turns = self
                .changed
                .wait(turns)
                .unwrap_or_else(PoisonError::into_inner);
        }
        RemoteTurn(self)
    }
}

impl Drop for RemoteTurn<'_> {
    fn drop(&mut self) {
        let mut turns = self.0.state.lock().unwrap_or_else(PoisonError::into_inner);
        turns.now = turns.now.wrapping_add(1);
        drop(turns);
        // All: the one whose turn it is need not be the one that a single wake reaches.
        self.0.changed.notify_all();
    }
}

/// Coordinates a [`RemoteStore`] with [`HealthGate`], [`RemoteCatalog`], and [`ChunkReadCache`].
pub struct RemoteBridge {
    pub(super) store: Arc<dyn RemoteStore>,
    pub(super) health: HealthGate,
    pub(super) catalog: RemoteCatalog,
    pub(super) cache: ChunkReadCache,
    hydrate_local: bool,
    allow_plaintext: bool,
    turns: Arc<RemoteTurns>,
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
            allow_plaintext: cfg.allow_plaintext,
            turns: Arc::default(),
        }
    }

    /// Whether a dataset that is not encrypted may use this store.
    #[must_use]
    pub const fn allows_plaintext(&self) -> bool {
        self.allow_plaintext
    }

    /// Shares the turns of the store with other datasets that use it (`WP-2.2b`).
    #[must_use]
    pub fn with_turns(mut self, turns: Arc<RemoteTurns>) -> Self {
        self.turns = turns;
        self
    }

    /// Waits for a turn at the store, for a batch of uploads, a collection or a purge (`WP-2.2b`).
    pub fn lock_remote_ops(&self) -> RemoteTurn<'_> {
        self.turns.take()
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
        if head.etag.len() > MAX_ETAG_LEN {
            // Recording it would fail the transaction for the whole batch.
            return Err(Error::new(
                ErrorKind::Unsupported,
                "the ETags of the store are longer than 256 bytes",
            ));
        }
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
                // Nothing refers to it. If this fails it is an orphan for a later collection.
                let _ = self.store.delete_object(&key);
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

    /// Uploads the next chunks of `backlog` that are not yet in the [`RemoteCatalog`], as whole sealed
    /// packs in the order of their ids: at most about [`DRAIN_BATCH_PACKS`], for about a minute.
    ///
    /// Coverage is judged by chunk address, never by pack id: only the catalog says what the remote
    /// holds (`INV-5`). Each upload is verified (`HEAD` size and `NFRO` footer, or the whole object if
    /// it was there already) before the pack is returned. A pack that is damaged, holds more than
    /// [`MAX_PACK_CHUNKS`] or a chunk that the store has already, or whose id a different remote object
    /// uses, is not uploaded; its readable missing chunks are copied into new packs that are. So the
    /// store holds each chunk once. Those exist only remotely: the drain never takes local capacity.
    /// Local packs are repaired by [`Self::repair_local_pack`], not here. What is left
    /// in [`DrainBacklog::missing`] after the last batch has no verified copy in the store.
    ///
    /// # Errors
    ///
    /// Lock poison errors. A failed upload is in [`DrainBatch::error`]: `Unavailable` if the remote
    /// tier is offline or suffers a transient upload/verify failure; `Corrupt` if remote verification
    /// detects a mismatch or rollback.
    pub fn drain_sealed_packs<B: PackBackend>(
        &self,
        local: &LocalTier<B>,
        dataset_id: DatasetId,
        backlog: &mut DrainBacklog,
    ) -> Result<DrainBatch> {
        if backlog.last_pack.is_none() {
            self.catalog.remove_known(&mut backlog.missing)?;
        }
        let mut summaries = local.pack_summaries()?;
        summaries.retain(|s| backlog.last_pack.is_none_or(|last| s.pack_id > last));
        summaries.sort_unstable_by_key(|s| s.pack_id);
        let mut batch = DrainBatch::default();
        // The catalog does not have them before the caller commits them.
        let mut sent: BTreeSet<ChunkAddress> = BTreeSet::new();
        let mut tried = 0usize;
        let started = self.health.clock.monotonic();
        for summary in summaries {
            if !summary
                .chunks
                .iter()
                .any(|(a, _)| backlog.missing.contains(a))
            {
                backlog.last_pack = Some(summary.pack_id);
                continue;
            }
            let taken = self
                .health
                .clock
                .monotonic()
                .saturating_duration_since(started);
            if batch.packs.len() >= DRAIN_BATCH_PACKS
                || sent.len() >= DRAIN_BATCH_CHUNKS
                || (taken >= DRAIN_BATCH_TIME && tried > 0)
            {
                batch.more = true;
                break;
            }
            // INV-5: nothing is inserted into `self.catalog` here. The caller MUST commit the packs
            // via `Record::RemoteCommit` and then call `commit_catalog`, so a partial failure can
            // never skip an uncommitted pack on retry.
            tried += 1;
            let before = batch.packs.len();
            let done = self.drain_pack(
                local,
                dataset_id,
                &summary,
                &backlog.missing,
                &sent,
                &mut batch.packs,
            );
            for pack in batch.packs.iter().skip(before) {
                for (addr, _, _) in &pack.chunks {
                    sent.insert(*addr);
                    backlog.missing.remove(addr);
                }
            }
            backlog.last_pack = Some(summary.pack_id);
            if let Err(e) = done {
                // Missing rights or wrong credentials are the same for every pack.
                let offline = matches!(
                    e.kind(),
                    ErrorKind::Unavailable | ErrorKind::PermissionDenied
                );
                batch.error.get_or_insert_with(|| {
                    Error::new(
                        e.kind(),
                        format!("pack {:016x}: {}", summary.pack_id, e.message()),
                    )
                    .with_source(e)
                });
                if offline {
                    break;
                }
            }
        }
        if !batch.more && batch.error.is_none() {
            for &addr in &backlog.missing {
                if local.is_pending(addr)? {
                    batch.error = Some(Error::new(
                        ErrorKind::Unavailable,
                        "a live chunk is not sealed yet; sync and drain again",
                    ));
                    break;
                }
            }
        }
        Ok(batch)
    }

    /// Uploads one local pack, or copies of its readable chunks in `missing` if it cannot go up as it
    /// is. `sent` went up in this batch already. What was uploaded is in `out` also after an error.
    fn drain_pack<B: PackBackend>(
        &self,
        local: &LocalTier<B>,
        dataset_id: DatasetId,
        summary: &LocalPackSummary,
        missing: &BTreeSet<ChunkAddress>,
        sent: &BTreeSet<ChunkAddress>,
        out: &mut Vec<DrainedPack>,
    ) -> Result<()> {
        let pid = summary.pack_id;
        if summary.chunks.len() <= MAX_PACK_CHUNKS
            && !self.catalog.contains_pack(pid)?
            && !self.catalog.overlaps(summary)?
            && !summary.chunks.iter().any(|(addr, _)| sent.contains(addr))
            && let Ok(bytes) = local.read_raw_pack(pid)
            && pack_is_intact(&bytes, dataset_id, pid)
            && let Some(pack) = self.try_upload_pack(dataset_id, pid, &bytes, false)?
        {
            out.push(pack);
            return Ok(());
        }
        for part in summary.chunks.chunks(MAX_PACK_CHUNKS) {
            let copies: BTreeMap<ChunkAddress, Vec<u8>> = part
                .iter()
                .filter(|(addr, _)| missing.contains(addr))
                .filter_map(|&(addr, _)| Some((addr, local.get_chunk_if_present(addr).ok()??)))
                .collect();
            if !copies.is_empty() {
                out.push(self.upload_copies(local, dataset_id, &copies, false)?);
            }
        }
        Ok(())
    }

    /// Uploads verified copies of some of `chunks`, from here or from the store, as one new pack that
    /// is not stored locally. `choose` is told which of `chunks` have no readable copy, and says
    /// which others to upload; there is no pack if it wants none.
    ///
    /// # Errors
    ///
    /// `Unavailable` if the store is needed and cannot be reached; `Corrupt` if the new object does not
    /// read back; as an upload otherwise.
    pub fn upload_chunks<B: PackBackend>(
        &self,
        local: &LocalTier<B>,
        dataset_id: DatasetId,
        chunks: &BTreeSet<ChunkAddress>,
        choose: &mut dyn FnMut(&BTreeSet<ChunkAddress>) -> BTreeSet<ChunkAddress>,
    ) -> Result<Option<DrainedPack>> {
        // Each with whether it is only in the store.
        let mut readable: BTreeMap<ChunkAddress, (Vec<u8>, bool)> = BTreeMap::new();
        let mut unreadable = BTreeSet::new();
        for &addr in chunks {
            if let Ok(Some(env)) = local.get_chunk_if_present(addr) {
                readable.insert(addr, (env, false));
                continue;
            }
            match self.fetch_remote_verified(dataset_id, addr) {
                Ok(env) => {
                    readable.insert(addr, (env, true));
                }
                Err(e) if e.kind() == ErrorKind::Corrupt => {
                    unreadable.insert(addr);
                }
                Err(e) => return Err(e),
            }
        }
        let wanted = choose(&unreadable);
        readable.retain(|addr, _| wanted.contains(addr));
        if readable.is_empty() {
            return Ok(None);
        }
        // The caller deletes the objects the last copies came from: the whole new one is read back.
        let last_copies = readable.values().any(|(_, remote)| *remote);
        let envelopes = readable.into_iter().map(|(a, (env, _))| (a, env)).collect();
        self.upload_copies(local, dataset_id, &envelopes, last_copies)
            .map(Some)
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
        if !self.health.allow_request() {
            return Err(Error::new(
                ErrorKind::Unavailable,
                "remote tier offline; cannot list pack ids",
            ));
        }
        let prefix = remote_dataset_prefix(dataset_id);
        let known = self.catalog.pack_ids()?.len();
        let mut used = Vec::new();
        self.for_each_object(&prefix, known, |meta| {
            used.extend(parse_remote_object_key(dataset_id, &meta.key));
        })?;
        self.health.record_success();
        local.skip_pack_ids(&used)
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
        let mut tried = BTreeSet::new();
        let mut first = None;
        // Looked up again after each failure: a collection may have moved the chunk meanwhile.
        while let Some(loc) = self.catalog.locate_untried(addr, &tried)? {
            match self.fetch_remote_at(dataset_id, addr, loc) {
                Err(e) if e.kind() == ErrorKind::Corrupt => {
                    first.get_or_insert(e);
                    tried.insert(loc.pack_id);
                }
                res => return res,
            }
        }
        Err(first.unwrap_or_else(|| {
            Error::new(
                ErrorKind::Corrupt,
                "referenced chunk missing from both local tier and remote catalog (INV-3/INV-6)",
            )
        }))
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

    /// Lists every object under `prefix`. Fails when the store does not advance, returns more than
    /// [`MAX_UNKNOWN_KEYS`] keys above `known`, or spreads them over too many pages ([`SHORT_PAGES`]).
    fn for_each_object(
        &self,
        prefix: &str,
        known: usize,
        mut each: impl FnMut(ObjectMeta),
    ) -> Result<()> {
        const PAGE: usize = 1024;
        let limit = known.saturating_add(MAX_UNKNOWN_KEYS);
        let mut total = 0usize;
        let mut pages = 0usize;
        let mut after: Option<String> = None;
        loop {
            let page = match self.store.list_objects(prefix, after.as_deref(), PAGE) {
                Ok(p) => p,
                Err(e) => {
                    if e.kind() == ErrorKind::Unavailable {
                        self.health.record_failure();
                    }
                    return Err(e);
                }
            };
            let Some(last) = page.last().map(|m| m.key.clone()) else {
                return Ok(());
            };
            total = total.saturating_add(page.len());
            if after.as_ref().is_some_and(|a| *a >= last) || total > limit {
                return Err(Error::new(
                    ErrorKind::Io,
                    "the remote listing does not advance or has far more objects than expected",
                ));
            }
            pages += 1;
            if pages > SHORT_PAGES + total / FEW_KEYS {
                return Err(Error::new(
                    ErrorKind::Io,
                    "the store returns too few objects with each page of its listing",
                ));
            }
            page.into_iter().for_each(&mut each);
            after = Some(last);
        }
    }

    /// Reconciles remote objects under `packs/<ds_hex>/` against the committed [`RemoteCatalog`]
    /// (`WP-2.2b`). Unrecognized keys are reported and left untouched. A committed pack counts as
    /// missing if it is not listed and the store does not find it by its name either.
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
        let mut listed_pack_ids = Vec::new();
        self.for_each_object(&prefix, committed.len(), |meta| {
            if let Some(pid) = parse_remote_object_key(dataset_id, &meta.key) {
                listed_pack_ids.push(pid);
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
        })?;
        let mut missing_committed_packs = Vec::new();
        for &pid in committed.difference(&seen_committed) {
            match self.store.head_object(&remote_object_key(dataset_id, pid)) {
                Ok(_) => {}
                Err(e) if e.kind() == ErrorKind::NotFound => missing_committed_packs.push(pid),
                Err(e) => {
                    if e.kind() == ErrorKind::Unavailable {
                        self.health.record_failure();
                    }
                    return Err(e);
                }
            }
        }
        self.health.record_success();
        Ok(ReconcileReport {
            orphans,
            missing_committed_packs,
            unrecognized_keys,
            listed_pack_ids,
        })
    }

    /// Deletes superseded or swept remote pack objects (`WP-2.2b`); returns how many went. Callers MUST
    /// durably commit `Record::RemoteGc` removing these pack ids BEFORE calling this method (`INV-7`).
    ///
    /// An object that the store refuses to delete does not keep the others.
    ///
    /// # Errors
    ///
    /// The first refusal, at the end; `Unavailable` at once if the store cannot be reached.
    pub fn delete_packs(&self, dataset_id: DatasetId, pack_ids: &[u64]) -> Result<usize> {
        let keys = pack_ids
            .iter()
            .map(|&pid| remote_object_key(dataset_id, pid));
        let mut deleted = 0;
        self.delete_keys(keys, |_| deleted += 1)?;
        Ok(deleted)
    }

    /// Deletes orphan remote object keys identified by [`Self::reconcile`] (`WP-2.2b`), and tells
    /// `deleted` each one that went. As [`Self::delete_packs`] otherwise.
    ///
    /// # Errors
    ///
    /// As [`Self::delete_packs`].
    pub fn delete_orphan_keys(&self, keys: &[String], deleted: impl FnMut(&str)) -> Result<()> {
        self.delete_keys(keys.iter().cloned(), deleted)
    }

    fn delete_keys(
        &self,
        keys: impl ExactSizeIterator<Item = String>,
        mut deleted: impl FnMut(&str),
    ) -> Result<()> {
        if keys.len() == 0 {
            return Ok(());
        }
        if !self.health.allow_request() {
            return Err(Error::new(
                ErrorKind::Unavailable,
                "remote tier offline; delete deferred",
            ));
        }
        let mut first = Ok(());
        for key in keys {
            match self.store.delete_object(&key) {
                Ok(()) => deleted(&key),
                Err(e) if e.kind() == ErrorKind::Unavailable => {
                    self.health.record_failure();
                    return Err(e);
                }
                Err(e) => {
                    first = first.and_then(|()| {
                        Err(Error::new(e.kind(), format!("{key}: {}", e.message())).with_source(e))
                    });
                }
            }
        }
        self.health.record_success();
        first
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
        let known = self.catalog.pack_ids()?.len();
        self.for_each_object(&prefix, known, |meta| keys.push(meta.key))?;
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
