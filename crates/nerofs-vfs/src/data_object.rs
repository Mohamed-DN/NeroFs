// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Mohamed-DN and NeroFS contributors
// Additional permission under AGPL-3.0 section 7: NeroFS Plugin Exception 1.0 (LICENSE-EXCEPTION.md)

//! [`ObjectData`]: the Virtual Object Mode [`DataStore`] over `nerofs-storage::object`
//! (`WP-2.1c`, `ADR-0014` D2–D5, `Q2-07`, `Q2-12`, `Q2-30`).
//!
//! Pure and deterministic (zero `unsafe`, zero OS I/O outside the injected [`PackBackend`], zero
//! `B-P2-04` banned APIs).
//!
//! - Mutations (`create_empty`, `write_at`, `truncate`, `remove`) stage logical updates against
//!   each inode's uncommitted overlay while enforcing `ApplyMode` (`R-1.5-19`) and the bounded
//!   [`LocalTier`] capacity, which the VFS checks before it acknowledges a write (OQ-5). Data that
//!   was acknowledged is always taken, so a full tier never keeps a dataset closed.
//! - `sync_dirty()` performs the background carve pass (`Q2-30`): merges staged edits with any
//!   partially overlapped verified committed chunks (preserving untouched sparse [`ExtentKind::Hole`]
//!   extents), re-chunks with seeded [`FastCdc`] (`K_d.cdc` for encrypted domains), seals each
//!   chunk into a fresh `NFCE` envelope (`compression = 0` per `Q2-12`, fresh 32-byte salt), stages
//!   and durably fsyncs `NFPK` packs (`INV-5`), and queues updated `NFMF` manifests (wrapped in
//!   `NFMV` when encrypted) for atomic commit with recovery cursor `V`.
//! - `read_at()` verifies every read end-to-end (`INV-3`, `INV-6`): explicit holes yield zeros;
//!   chunks verify `BLAKE3(envelope) == address`, AEAD tag, dataset/domain/epoch binding,
//!   `keyed_tag(plaintext) == inner.tag == manifest.tag`, and `plain_len`. Unproven or damaged
//!   ranges always return `ErrorKind::Corrupt` (never silent zero-fill).

use std::collections::{BTreeMap, BTreeSet};
use std::sync::atomic::AtomicBool;
use std::sync::{Arc, Mutex, MutexGuard};

use nerofs_core::crypto::{
    AEAD_TAG_LEN, AeadAlg, HEADER_LEN, INNER_HEADER_LEN, SealChunkParams, open_chunk, seal_chunk,
};
use nerofs_core::id::{DatasetId, DomainId, Generation, InodeId, KeyEpoch};
use nerofs_core::rand::Rng;
use nerofs_core::space::HostRoom;
use nerofs_core::{Error, ErrorKind, Result};
use nerofs_metadata::schema::{
    RemoteChunkSpan, RemotePackMeta, manifest_key, open_meta_value, seal_meta_value,
};
use nerofs_storage::object::cdc::{ChunkPolicy, FastCdc};
use nerofs_storage::object::gc::{CarveHoldGuard, GcHolds};
use nerofs_storage::object::manifest::{
    ChunkRef, Extent, ExtentKind, HOLE_EXTENT_LEN, MANIFEST_HEADER_LEN, MAX_EXTENT_LEN, Manifest,
    ReadSpan,
};
use nerofs_storage::object::pack::{PACK_ENTRY_LEN, PACK_FOOTER_LEN, PACK_HEADER_LEN};
use nerofs_storage::object::remote_tier::{DrainBacklog, DrainBatch, DrainedPack, RemoteBridge};
use nerofs_storage::object::tier::{CompactionOutcome, LocalPackSummary, LocalTier, PackBackend};

use crate::crypto::DatasetCrypto;
use crate::data::{ApplyMode, DataEdit, DataSpace, DataStore, MAX_IO};
use crate::data_scrub::{ScrubData, Unreadable};
use crate::vfs::manifest_room;

mod scrub;

/// Default maximum logical file size for the object plane (16 TiB, matching ext4).
pub const DEFAULT_OBJECT_MAX_FILE_SIZE: u64 = 16 * 1024 * 1024 * 1024 * 1024;
/// Attempts of a read that changes of the file and collections overtake.
const MAX_OVERTAKEN_READS: u32 = 16;
/// A file with this many extents takes no more edits. Each checkpoint writes all of them again, and
/// the manifest is in memory several times (up to 90 MB each) while it is written. As each write is carved on its own, this also bounds the size of a file: about 1 TiB in
/// writes of 1 MiB, 4 GiB in writes of 4 KiB.
const MAX_EDITABLE_EXTENTS: usize = 1 << 20;
/// Fixed file-slot count reported in `DataSpace`.
const REPORTED_FILE_SLOTS: u64 = 1 << 24;

/// Whether nothing replaced the manifest `b` that was read.
fn same(a: Option<&Arc<Manifest>>, b: Option<&Arc<Manifest>>) -> bool {
    match (a, b) {
        (Some(a), Some(b)) => Arc::ptr_eq(a, b),
        (a, b) => a.is_none() && b.is_none(),
    }
}

/// Chunks that one checkpoint found unreadable in a file. They count as unreadable until it is
/// done, so that all edits beside such a chunk are treated alike, and it is asked for only once.
type Lost = BTreeSet<nerofs_core::id::ChunkAddress>;

#[derive(Debug, Clone)]
enum PendingEdit {
    /// `None` if a replayed record touches a file that is not there (see `ensure_live`).
    CreateEmpty {
        domain: Option<DomainId>,
    },
    Write {
        offset: u64,
        bytes: Arc<[u8]>,
    },
    Truncate {
        size: u64,
    },
    PunchHole {
        offset: u64,
        len: u64,
    },
}

#[derive(Debug, Default)]
struct State {
    /// Committed manifests (loaded at open and updated after each `sync_dirty` carve).
    committed: BTreeMap<InodeId, Arc<Manifest>>,
    /// Uncommitted edits since the last `sync_dirty` carve.
    staged: BTreeMap<InodeId, Vec<PendingEdit>>,
    /// Inodes deleted since the last `sync_dirty` carve.
    removed: BTreeSet<InodeId>,
    /// Manifest updates awaiting atomic commit alongside cursor `V` in `checkpoint`.
    manifest_updates: BTreeMap<InodeId, Option<Vec<u8>>>,
    /// Approximate bytes held in `staged` (checked against `tier.capacity_bytes()`).
    staged_bytes: u64,
    /// Manifests and catalog rows that could not be decoded.
    unreadable: Unreadable,
    /// Sticky failure flag (`INV-2`).
    failed: bool,
}

impl State {
    fn drop_staged(&mut self, id: InodeId) {
        let edits = self.staged.remove(&id).unwrap_or_default();
        let freed = edits.iter().map(|e| match e {
            PendingEdit::Write { bytes, .. } => bytes.len() as u64,
            PendingEdit::CreateEmpty { .. }
            | PendingEdit::Truncate { .. }
            | PendingEdit::PunchHole { .. } => 0,
        });
        self.staged_bytes = self.staged_bytes.saturating_sub(freed.sum());
    }
}

/// Zero-RNG placeholder used only for `AeadAlg::None` unencrypted `NFCE` envelopes.
#[derive(Debug)]
struct NoRng;

impl Rng for NoRng {
    fn fill_bytes(&mut self, dest: &mut [u8]) -> Result<()> {
        if dest.is_empty() {
            Ok(())
        } else {
            Err(Error::new(
                ErrorKind::InvalidArgument,
                "unencrypted NFCE envelope must not draw randomness",
            ))
        }
    }
}

/// Virtual Object Mode data store backed by a size-bounded [`LocalTier`].
#[derive(Debug)]
pub struct ObjectData<B: PackBackend> {
    tier: LocalTier<B>,
    dataset_id: DatasetId,
    crypto: Option<Arc<DatasetCrypto>>,
    policy: ChunkPolicy,
    max_file_size: u64,
    max_extents: usize,
    remote: Option<Arc<RemoteBridge>>,
    holds: Arc<GcHolds>,
    state: Mutex<State>,
    /// Whether some manifest is unknown, readable without the lock.
    any_unreadable: AtomicBool,
}

impl<B: PackBackend> ObjectData<B> {
    /// Creates an `ObjectData` store over `tier`.
    #[must_use]
    pub fn new(
        tier: LocalTier<B>,
        dataset_id: DatasetId,
        crypto: Option<Arc<DatasetCrypto>>,
        policy: ChunkPolicy,
        max_file_size: u64,
    ) -> Self {
        Self {
            tier,
            dataset_id,
            crypto,
            policy,
            max_file_size,
            max_extents: MAX_EDITABLE_EXTENTS,
            remote: None,
            holds: Arc::new(GcHolds::new()),
            state: Mutex::new(State::default()),
            any_unreadable: AtomicBool::new(false),
        }
    }

    /// Replaces [`MAX_EDITABLE_EXTENTS`].
    #[cfg(test)]
    pub(crate) fn with_max_extents(mut self, max: usize) -> Self {
        self.max_extents = max;
        self
    }

    /// Attaches a [`RemoteBridge`] for `remote-durable` draining, remote ranged reads, offline
    /// mode, sequential prefetch, and optional local hydration (`WP-2.2a`).
    #[must_use]
    pub fn with_remote(mut self, remote: Arc<RemoteBridge>) -> Self {
        self.remote = Some(remote);
        self
    }

    /// Borrows the attached [`RemoteBridge`], if any.
    #[must_use]
    pub const fn remote(&self) -> Option<&Arc<RemoteBridge>> {
        self.remote.as_ref()
    }

    fn fetch_envelope(
        &self,
        address: nerofs_core::id::ChunkAddress,
        prefetch_addrs: &[nerofs_core::id::ChunkAddress],
    ) -> Result<Vec<u8>> {
        if let Some(remote) = &self.remote {
            remote.get_chunk(&self.tier, self.dataset_id, address, prefetch_addrs)
        } else {
            self.tier.get_chunk(address)
        }
    }

    /// The next `count` chunks after file offset `at`, without holes.
    fn collect_prefetch_addrs(
        manifest: &Manifest,
        at: u64,
        count: usize,
    ) -> Vec<nerofs_core::id::ChunkAddress> {
        if count == 0 {
            return Vec::new();
        }
        let next = manifest.extents.partition_point(|e| e.file_offset <= at);
        let mut seen = BTreeSet::new();
        manifest
            .extents
            .iter()
            .skip(next)
            .filter_map(|ext| ext.chunk_ref().map(|c| c.address))
            .filter(|address| seen.insert(*address))
            .take(count)
            .collect()
    }

    /// Borrows the underlying local pack tier (for capacity inspection and `T-K1` smoke tests).
    #[must_use]
    pub const fn tier(&self) -> &LocalTier<B> {
        &self.tier
    }

    /// Returns a cloned snapshot of an inode's committed manifest (for tests/diagnostics).
    ///
    /// # Errors
    ///
    /// Lock poison errors.
    pub fn committed_manifest(&self, id: InodeId) -> Result<Option<Manifest>> {
        Ok(self.lock()?.committed.get(&id).map(|m| (**m).clone()))
    }

    fn lock(&self) -> Result<MutexGuard<'_, State>> {
        self.state
            .lock()
            .map_err(|_| Error::new(ErrorKind::Io, "ObjectData lock poisoned"))
    }

    fn writable(st: &State) -> Result<()> {
        if st.failed {
            Err(Error::new(
                ErrorKind::ReadOnly,
                "object data store has failed (INV-2); reopen dataset",
            ))
        } else {
            Ok(())
        }
    }

    fn default_domain(&self) -> DomainId {
        self.crypto
            .as_ref()
            .map_or_else(|| DomainId::from_bytes([0u8; 16]), |c| c.default_domain())
    }

    /// The key epoch for new chunks of `domain`. Without a key the answer does not matter: sealing a
    /// chunk then fails, while an edit that seals nothing still works.
    fn write_epoch(&self, domain: DomainId) -> KeyEpoch {
        self.crypto
            .as_ref()
            .and_then(|c| c.write_epoch(domain).ok())
            .unwrap_or(KeyEpoch::INITIAL)
    }

    fn is_live(st: &State, id: InodeId) -> bool {
        if st.removed.contains(&id) {
            return false;
        }
        st.staged.contains_key(&id) || st.committed.contains_key(&id)
    }

    /// Whether nothing but a damaged manifest says what the file holds.
    fn is_unknown(st: &State, id: InodeId) -> bool {
        !st.removed.contains(&id)
            && !st.staged.contains_key(&id)
            && st.unreadable.manifests.contains(&id)
    }

    fn ensure_live(st: &mut State, id: InodeId, mode: ApplyMode) -> Result<()> {
        if Self::is_live(st, id) {
            return Ok(());
        }
        match mode {
            ApplyMode::Steady => Err(Error::new(
                ErrorKind::Corrupt,
                "object data missing for live inode",
            )),
            ApplyMode::Recovery => {
                st.removed.remove(&id);
                st.staged
                    .entry(id)
                    .or_default()
                    .push(PendingEdit::CreateEmpty { domain: None });
                Ok(())
            }
        }
    }

    fn logical_size(st: &State, id: InodeId) -> Option<u64> {
        if st.removed.contains(&id) {
            return None;
        }
        let has_staged = st.staged.contains_key(&id);
        let base = st.committed.get(&id).map(|m| m.file_size);
        if !has_staged {
            return base;
        }
        let mut size = base.unwrap_or(0);
        if let Some(edits) = st.staged.get(&id) {
            for e in edits {
                match e {
                    PendingEdit::CreateEmpty { .. } => size = 0,
                    PendingEdit::Write { offset, bytes } => {
                        let end = offset.saturating_add(bytes.len() as u64);
                        size = size.max(end);
                    }
                    PendingEdit::Truncate { size: s } => size = *s,
                    PendingEdit::PunchHole { .. } => {}
                }
            }
        }
        Some(size)
    }

    /// Reads and verifies a slice `[off, off + len)` strictly from a committed [`Manifest`]
    /// (`INV-3`, `INV-6`).
    fn read_manifest_slice(&self, manifest: &Manifest, off: u64, len: usize) -> Result<Vec<u8>> {
        let spans = manifest.plan_read(off, len)?;
        let read_end = off.saturating_add(len as u64).min(manifest.file_size);
        let prefetch_count = self
            .remote
            .as_ref()
            .map_or(0, |r| r.cache().record_read(manifest.inode, off, read_end));
        let mut out = Vec::with_capacity(
            len.min(usize::try_from(manifest.file_size.saturating_sub(off)).unwrap_or(len)),
        );
        for span in spans {
            match span {
                ReadSpan::Hole { len: n } => out.resize(out.len().saturating_add(n), 0),
                ReadSpan::Chunk {
                    address,
                    tag,
                    key_epoch,
                    chunk_offset,
                    slice_len,
                } => {
                    let prefetch = Self::collect_prefetch_addrs(
                        manifest,
                        off.saturating_add(out.len() as u64),
                        prefetch_count,
                    );
                    let env = self.fetch_envelope(address, &prefetch)?;
                    let opened = if let Some(c) = &self.crypto {
                        let sub = c.domain_subkeys(manifest.domain_id, key_epoch)?;
                        let o = open_chunk(
                            &env,
                            c.dataset_id(),
                            manifest.domain_id,
                            Some(address),
                            Some(tag),
                            Some(&sub),
                        )?;
                        if o.header.aead_alg != AeadAlg::Aes256GcmHkdfSha256 {
                            return Err(Error::new(
                                ErrorKind::Corrupt,
                                "unencrypted NFCE chunk inside encrypted object dataset",
                            ));
                        }
                        o
                    } else {
                        let o = open_chunk(
                            &env,
                            self.dataset_id,
                            manifest.domain_id,
                            Some(address),
                            Some(tag),
                            None,
                        )?;
                        if o.header.aead_alg != AeadAlg::None {
                            return Err(Error::new(
                                ErrorKind::Corrupt,
                                "encrypted NFCE chunk inside unencrypted object dataset",
                            ));
                        }
                        o
                    };
                    if opened.header.key_epoch != key_epoch {
                        return Err(Error::new(
                            ErrorKind::Corrupt,
                            "chunk envelope key_epoch disagrees with manifest extent",
                        ));
                    }
                    let end = chunk_offset
                        .checked_add(slice_len)
                        .ok_or_else(|| Error::new(ErrorKind::Corrupt, "chunk slice overflow"))?;
                    let slice = opened.plaintext.get(chunk_offset..end).ok_or_else(|| {
                        Error::new(
                            ErrorKind::Corrupt,
                            "chunk plaintext shorter than manifest extent",
                        )
                    })?;
                    out.extend_from_slice(slice);
                }
            }
        }
        Ok(out)
    }

    /// Reads one full committed chunk and verifies it end-to-end (`INV-6`).
    fn read_verified_full_chunk(
        &self,
        domain_id: DomainId,
        expected_epoch: KeyEpoch,
        address: nerofs_core::id::ChunkAddress,
        tag: nerofs_core::id::KeyedTag,
    ) -> Result<Vec<u8>> {
        let env = self.fetch_envelope(address, &[])?;
        let opened = if let Some(c) = &self.crypto {
            let sub = c.domain_subkeys(domain_id, expected_epoch)?;
            let o = open_chunk(
                &env,
                c.dataset_id(),
                domain_id,
                Some(address),
                Some(tag),
                Some(&sub),
            )?;
            if o.header.aead_alg != AeadAlg::Aes256GcmHkdfSha256 {
                return Err(Error::new(
                    ErrorKind::Corrupt,
                    "unencrypted NFCE chunk in encrypted object dataset",
                ));
            }
            o
        } else {
            let o = open_chunk(
                &env,
                self.dataset_id,
                domain_id,
                Some(address),
                Some(tag),
                None,
            )?;
            if o.header.aead_alg != AeadAlg::None {
                return Err(Error::new(
                    ErrorKind::Corrupt,
                    "encrypted NFCE chunk in unencrypted object dataset",
                ));
            }
            o
        };
        if opened.header.key_epoch != expected_epoch {
            return Err(Error::new(
                ErrorKind::Corrupt,
                "chunk envelope key_epoch disagrees with manifest extent",
            ));
        }
        Ok(opened.plaintext)
    }

    /// Chunks `data` starting at `base_offset`, seals fresh `NFCE` envelopes (`Q2-12`, `Q2-30`),
    /// stages them into `self.tier`, and returns the resulting `Extent` list.
    fn carve_and_stage(
        &self,
        domain_id: DomainId,
        key_epoch: KeyEpoch,
        base_offset: u64,
        data: &[u8],
        pin_guards: &mut Vec<CarveHoldGuard>,
    ) -> Result<Vec<Extent>> {
        if data.is_empty() {
            return Ok(Vec::new());
        }
        let chunker = if let Some(c) = &self.crypto {
            let sub = c.domain_subkeys(domain_id, key_epoch)?;
            FastCdc::from_seed(sub.cdc.as_bytes(), self.policy)
        } else {
            FastCdc::unencrypted(self.policy)
        };
        let ranges = chunker.chunk_ranges(data);
        let mut extents = Vec::with_capacity(ranges.len());
        for range in ranges {
            let slice = data
                .get(range.clone())
                .ok_or_else(|| Error::new(ErrorKind::Corrupt, "FastCDC range out of bounds"))?;
            let (env, addr, tag) = if let Some(c) = &self.crypto {
                let sub = c.domain_subkeys(domain_id, key_epoch)?;
                c.with_rng(|rng| {
                    seal_chunk(
                        SealChunkParams {
                            dataset_id: c.dataset_id(),
                            domain_id,
                            key_epoch,
                            chunk_policy_id: self.policy.id(),
                            aead_alg: AeadAlg::Aes256GcmHkdfSha256,
                            subkeys: Some(&sub),
                        },
                        slice,
                        rng,
                    )
                })?
            } else {
                let mut unused = NoRng;
                seal_chunk(
                    SealChunkParams {
                        dataset_id: self.dataset_id,
                        domain_id,
                        key_epoch,
                        chunk_policy_id: self.policy.id(),
                        aead_alg: AeadAlg::None,
                        subkeys: None,
                    },
                    slice,
                    &mut unused,
                )?
            };
            pin_guards.push(self.holds.pin_carve_chunks(BTreeSet::from([addr])));
            let staged_addr = self.tier.stage_acknowledged_chunk(env)?;
            if staged_addr != addr {
                return Err(Error::new(
                    ErrorKind::Corrupt,
                    "local tier returned mismatched chunk address",
                ));
            }
            let plain_len = u32::try_from(slice.len())
                .map_err(|_| Error::new(ErrorKind::InvalidArgument, "chunk exceeds u32"))?;
            extents.push(Extent {
                file_offset: base_offset.saturating_add(range.start as u64),
                plain_len,
                kind: ExtentKind::Chunk {
                    address: addr,
                    tag,
                    key_epoch,
                },
            });
        }
        Ok(extents)
    }

    /// Reads the bytes of a chunk-backed extent that an edit partially overlaps.
    ///
    /// `Ok(None)` means the chunk cannot be read now: damaged everywhere, or only on a remote that
    /// is offline. The edit was acknowledged, so the carve must go on (`INV-1`); the caller keeps
    /// the untouched part as an [`ExtentKind::Slice`] of the same chunk. That gives nothing up: a
    /// read of the slice verifies the chunk as before, fails while it is unreadable, and works
    /// again as soon as any copy verifies.
    ///
    /// # Errors
    ///
    /// Any other failure, such as a missing domain key.
    fn read_extent_for_carve(
        &self,
        ino: InodeId,
        domain: DomainId,
        ext: &Extent,
        lost: &mut Lost,
    ) -> Result<Option<Vec<u8>>> {
        let c = ext.chunk_ref().ok_or_else(|| {
            Error::new(
                ErrorKind::InvalidArgument,
                "extent is not backed by a chunk",
            )
        })?;
        if lost.contains(&c.address) {
            return Ok(None);
        }
        let mut res = self.read_verified_full_chunk(domain, c.key_epoch, c.address, c.tag);
        if matches!(&res, Err(e) if matches!(e.kind(), ErrorKind::Corrupt | ErrorKind::Io)) {
            // Rule out a transient bad read before giving up on merging.
            res = self.read_verified_full_chunk(domain, c.key_epoch, c.address, c.tag);
        }
        let err = match res {
            Ok(pt) => {
                let start = usize::try_from(c.chunk_offset).ok();
                let len = usize::try_from(ext.plain_len).ok();
                let part = start
                    .zip(len)
                    .and_then(|(s, l)| Some(s..s.checked_add(l)?))
                    .and_then(|r| pt.get(r));
                match part {
                    Some(bytes) => return Ok(Some(bytes.to_vec())),
                    None => Error::new(
                        ErrorKind::Corrupt,
                        "chunk plaintext shorter than manifest extent",
                    ),
                }
            }
            Err(e) => e,
        };
        if !matches!(
            err.kind(),
            ErrorKind::Corrupt | ErrorKind::Io | ErrorKind::Unavailable
        ) {
            return Err(err);
        }
        tracing::warn!(
            inode = ino.get(),
            file_offset = ext.file_offset,
            len = ext.plain_len,
            kind = ?err.kind(),
            "edit overlaps an unreadable chunk; its untouched bytes are kept by reference"
        );
        lost.insert(c.address);
        Ok(None)
    }

    /// Extents for the part `[start, end)` of `ext` that an edit leaves alone: freshly carved from
    /// `plain` (the extent's bytes), or a slice of the same chunk when it could not be read.
    fn keep_part(
        &self,
        domain: DomainId,
        ext: &Extent,
        plain: Option<&[u8]>,
        (start, end): (u64, u64),
        pin_guards: &mut Vec<CarveHoldGuard>,
    ) -> Result<Vec<Extent>> {
        let Some(plain) = plain else {
            return Ok(vec![ext.slice(start, end)?]);
        };
        let range = || {
            let from = usize::try_from(start.checked_sub(ext.file_offset)?).ok()?;
            let to = usize::try_from(end.checked_sub(ext.file_offset)?).ok()?;
            plain.get(from..to)
        };
        let part = range()
            .ok_or_else(|| Error::new(ErrorKind::Corrupt, "kept range outside its extent"))?;
        self.carve_and_stage(domain, self.write_epoch(domain), start, part, pin_guards)
    }

    /// Applies one `PendingEdit` onto a working `Manifest`, keeping untouched sparse holes intact
    /// and rewriting only chunks partially overlapped by the edit. The caller ends with
    /// [`Manifest::finish`].
    fn apply_edit_to_manifest(
        &self,
        m: &mut Manifest,
        edit: &PendingEdit,
        pin_guards: &mut Vec<CarveHoldGuard>,
        lost: &mut Lost,
    ) -> Result<()> {
        let domain = m.domain_id;
        let epoch = self.write_epoch(domain);
        match edit {
            PendingEdit::CreateEmpty { domain: new } => {
                let domain = new.unwrap_or(domain);
                *m = Manifest::empty(m.inode, m.generation, domain, self.policy.id());
                Ok(())
            }
            PendingEdit::Truncate { size: new_size } => {
                let new_size = *new_size;
                if new_size >= m.file_size {
                    return m.splice_truncate(new_size);
                }
                // Check if `new_size` cuts inside an existing chunk extent.
                let mut split: Option<Extent> = None;
                for ext in m.overlapping(new_size, new_size + 1) {
                    let ext_end = ext
                        .end()
                        .ok_or_else(|| Error::new(ErrorKind::Corrupt, "extent overflow"))?;
                    if ext.file_offset < new_size && ext_end > new_size {
                        split = ext.chunk_ref().map(|_| *ext);
                        break;
                    }
                }
                let Some(ext) = split else {
                    return m.splice_truncate(new_size);
                };
                let start = ext.file_offset;
                let plain = self.read_extent_for_carve(m.inode, domain, &ext, lost)?;
                let kept = self.keep_part(
                    domain,
                    &ext,
                    plain.as_deref(),
                    (start, new_size),
                    pin_guards,
                )?;
                // Drop the cut chunk first, then insert what is kept of it.
                m.splice_truncate(start)?;
                m.splice_range(start, new_size, kept)
            }
            PendingEdit::PunchHole { offset, len } => {
                if *len == 0 || *offset >= m.file_size {
                    return Ok(());
                }
                let p_start = *offset;
                let p_end = p_start.saturating_add(*len).min(m.file_size);
                if p_end <= p_start {
                    return Ok(());
                }
                // Preserve the untouched prefix/suffix of partially overlapped chunks, freshly carved
                // or, if the chunk cannot be read, by reference; replace [p_start, p_end) with an
                // explicit Hole (INV-3, PC-63).
                let mut r_start = p_start;
                let mut r_end = p_end;
                let mut repl = Vec::new();
                let mut right = Vec::new();
                for ext in m.overlapping(p_start, p_end) {
                    let ext_end = ext
                        .end()
                        .ok_or_else(|| Error::new(ErrorKind::Corrupt, "extent overflow"))?;
                    if ext.chunk_ref().is_none() {
                        continue;
                    }
                    let need_left = ext.file_offset < p_start;
                    let need_right = ext_end > p_end;
                    if !need_left && !need_right {
                        continue;
                    }
                    let plain = self.read_extent_for_carve(m.inode, domain, ext, lost)?;
                    if need_left {
                        r_start = ext.file_offset;
                        repl = self.keep_part(
                            domain,
                            ext,
                            plain.as_deref(),
                            (ext.file_offset, p_start),
                            pin_guards,
                        )?;
                    }
                    if need_right {
                        r_end = ext_end;
                        right = self.keep_part(
                            domain,
                            ext,
                            plain.as_deref(),
                            (p_end, ext_end),
                            pin_guards,
                        )?;
                    }
                }
                let mut hole_pos = p_start;
                let mut rem = p_end - p_start;
                while rem > 0 {
                    let seg = rem.min(u64::from(u32::MAX));
                    let seg_u32 = u32::try_from(seg).map_err(|_| {
                        Error::new(ErrorKind::Corrupt, "hole segment overflows u32")
                    })?;
                    repl.push(Extent {
                        file_offset: hole_pos,
                        plain_len: seg_u32,
                        kind: ExtentKind::Hole,
                    });
                    hole_pos += seg;
                    rem -= seg;
                }
                repl.extend(right);
                m.splice_range(r_start, r_end, repl)
            }
            PendingEdit::Write { offset, bytes } => {
                if bytes.is_empty() {
                    return Ok(());
                }
                let w_start = *offset;
                let w_end = w_start.checked_add(bytes.len() as u64).ok_or_else(|| {
                    Error::new(ErrorKind::InvalidArgument, "write range overflows u64")
                })?;

                // Expand [w_start, w_end) over every partially overlapped chunk that can be read, and
                // keep the untouched part of one that cannot by reference. Chunks lying fully
                // inside the write are replaced without being read.
                let mut r_start = w_start;
                let mut r_end = w_end;
                let mut loaded: Vec<(u64, Vec<u8>)> = Vec::new();
                let mut kept_left: Option<Extent> = None;
                let mut kept_right: Option<Extent> = None;
                for ext in m.overlapping(w_start, w_end) {
                    let ext_end = ext
                        .end()
                        .ok_or_else(|| Error::new(ErrorKind::Corrupt, "extent overflow"))?;
                    if ext.chunk_ref().is_none() {
                        continue;
                    }
                    let need_left = ext.file_offset < w_start;
                    let need_right = ext_end > w_end;
                    if !need_left && !need_right {
                        continue;
                    }
                    if let Some(pt) = self.read_extent_for_carve(m.inode, domain, ext, lost)? {
                        r_start = r_start.min(ext.file_offset);
                        r_end = r_end.max(ext_end);
                        loaded.push((ext.file_offset, pt));
                    } else {
                        if need_left {
                            kept_left = Some(ext.slice(ext.file_offset, w_start)?);
                        }
                        if need_right {
                            kept_right = Some(ext.slice(w_end, ext_end)?);
                        }
                    }
                }
                let merged_len = usize::try_from(r_end - r_start).map_err(|_| {
                    Error::new(ErrorKind::InvalidArgument, "merged chunk too large")
                })?;
                let mut merged = vec![0u8; merged_len];
                for (start, pt) in &loaded {
                    let dst_off = usize::try_from(start - r_start)
                        .map_err(|_| Error::new(ErrorKind::Corrupt, "offset overflow"))?;
                    let dst = dst_off
                        .checked_add(pt.len())
                        .and_then(|end| merged.get_mut(dst_off..end))
                        .ok_or_else(|| {
                            Error::new(ErrorKind::Corrupt, "chunk out of bounds during merge")
                        })?;
                    dst.copy_from_slice(pt);
                }

                // Overlay the new write bytes.
                let w_rel = usize::try_from(w_start - r_start)
                    .map_err(|_| Error::new(ErrorKind::Corrupt, "write rel offset overflow"))?;
                let w_slice_end = w_rel.checked_add(bytes.len()).ok_or_else(|| {
                    Error::new(ErrorKind::Corrupt, "write slice end overflows usize")
                })?;
                if let Some(dst) = merged.get_mut(w_rel..w_slice_end) {
                    dst.copy_from_slice(bytes);
                } else {
                    return Err(Error::new(
                        ErrorKind::Corrupt,
                        "write slice out of bounds during merge",
                    ));
                }
                let new_chunks =
                    self.carve_and_stage(domain, epoch, r_start, &merged, pin_guards)?;
                let mut repl = Vec::with_capacity(new_chunks.len().saturating_add(2));
                if let Some(ext) = kept_left {
                    r_start = ext.file_offset;
                    repl.push(ext);
                }
                repl.extend(new_chunks);
                if let Some(ext) = kept_right {
                    r_end = r_end.saturating_add(u64::from(ext.plain_len));
                    repl.push(ext);
                }
                m.splice_range(r_start, r_end, repl)
            }
        }
    }

    /// The catalog rows of these packs were just written or deleted.
    fn forget_damaged_rows(&self, pack_ids: &[u64]) -> Result<()> {
        let mut st = self.lock()?;
        for id in pack_ids {
            st.unreadable.catalog_rows.remove(id);
        }
        Ok(())
    }

    /// Opens and decodes the stored bytes of the `M` row of `ino`.
    fn open_manifest(&self, ino: InodeId, raw: &[u8]) -> Result<Manifest> {
        let m = if let Some(c) = &self.crypto {
            let kv_key = manifest_key(ino, 0);
            let plain = open_meta_value(c.dataset_subkeys(), c.dataset_id(), &kv_key, raw)?;
            Manifest::decode(&plain)?
        } else {
            Manifest::decode(raw)?
        };
        if m.inode != ino {
            return Err(Error::new(
                ErrorKind::Corrupt,
                "manifest inode id disagrees with metadata key",
            ));
        }
        Ok(m)
    }

    /// Applies the staged edits of one inode in order. Writes in a row that touch the same chunk are
    /// merged first: one by one, each would seal and store a new copy of the whole chunk, and many
    /// small writes would fill the tier.
    fn apply_edits_to_manifest(
        &self,
        m: &mut Manifest,
        edits: &[PendingEdit],
        pin_guards: &mut Vec<CarveHoldGuard>,
        lost: &mut Lost,
    ) -> Result<()> {
        let both_write = |a: &PendingEdit, b: &PendingEdit| {
            matches!(
                (a, b),
                (PendingEdit::Write { .. }, PendingEdit::Write { .. })
            )
        };
        for run in edits.chunk_by(both_write) {
            self.apply_run(m, run, pin_guards, lost)?;
        }
        Ok(())
    }

    fn apply_run(
        &self,
        m: &mut Manifest,
        run: &[PendingEdit],
        pin_guards: &mut Vec<CarveHoldGuard>,
        lost: &mut Lost,
    ) -> Result<()> {
        if run.len() < 2 {
            for edit in run {
                self.apply_edit_to_manifest(m, edit, pin_guards, lost)?;
            }
            return Ok(());
        }
        let groups = group_writes(m, run)?;
        for group in groups.into_iter().flat_map(WriteGroup::windows) {
            for edit in self.merge_writes(m, &group, lost)? {
                self.apply_edit_to_manifest(m, &edit, pin_guards, lost)?;
            }
        }
        Ok(())
    }

    /// Writes with the effect of the whole group, as few as possible; the bytes between its parts
    /// come from the chunks they share.
    ///
    /// Between chunks that cannot be read now there is one write, so each readable chunk is made
    /// again once. Over an unreadable chunk only the written bytes are joined, which needs no read;
    /// the rest of that chunk is kept by reference.
    fn merge_writes(
        &self,
        m: &Manifest,
        group: &WriteGroup<'_>,
        lost: &mut Lost,
    ) -> Result<Vec<PendingEdit>> {
        if let [(offset, bytes)] = group.writes[..] {
            return Ok(vec![PendingEdit::Write {
                offset,
                bytes: bytes.into(),
            }]);
        }
        let written: Vec<(u64, u64)> = touching(&group.writes)
            .iter()
            .filter_map(|parts| range_of(parts))
            .collect();
        let mut chunks = Vec::new();
        for ext in m.overlapping(group.start, group.end) {
            let end = ext
                .end()
                .ok_or_else(|| Error::new(ErrorKind::Corrupt, "extent overflow"))?;
            // Nothing is left of what the writes cover completely, so it is neither read nor a border.
            if ext.chunk_ref().is_some() && !group.covers(&written, ext.file_offset, end) {
                let plain = self.read_extent_for_carve(m.inode, m.domain_id, ext, lost)?;
                chunks.push((ext.file_offset, end, plain));
            }
        }
        let mut edits = Vec::new();
        let mut from = group.start;
        for (start, end, _) in chunks.iter().filter(|c| c.2.is_none()) {
            edits.extend(merge_parts(&group.within(from, *start), &chunks)?);
            for joined in touching(&group.within(*start, *end)) {
                edits.extend(merge_parts(&joined, &chunks)?);
            }
            from = *end;
        }
        edits.extend(merge_parts(&group.within(from, group.end), &chunks)?);
        Ok(edits)
    }

    /// The bytes of a file in the state `base` with `edits` on top.
    fn read_from(
        &self,
        base_opt: Option<&Manifest>,
        edits: Option<&[PendingEdit]>,
        off: u64,
        len: usize,
    ) -> Result<Vec<u8>> {
        let Some(edits) = edits else {
            let manifest = base_opt.ok_or_else(|| {
                Error::new(
                    ErrorKind::Corrupt,
                    "live object inode has no manifest (INV-3)",
                )
            })?;
            return self.read_manifest_slice(manifest, off, len);
        };
        if len == 0 {
            return Ok(Vec::new());
        }
        // Compute effective logical size and apply staged edits over the requested read window.
        let mut eff_size = base_opt.as_ref().map_or(0, |m| m.file_size);
        let mut base_valid_end = eff_size;
        let mut base_reset = base_opt.is_none();
        for e in edits {
            match e {
                PendingEdit::CreateEmpty { .. } => {
                    eff_size = 0;
                    base_valid_end = 0;
                    base_reset = true;
                }
                PendingEdit::Truncate { size } => {
                    eff_size = *size;
                    base_valid_end = base_valid_end.min(*size);
                }
                PendingEdit::Write { offset, bytes } => {
                    eff_size = eff_size.max(offset.saturating_add(bytes.len() as u64));
                }
                PendingEdit::PunchHole { .. } => {}
            }
        }
        if off >= eff_size {
            return Ok(Vec::new());
        }
        let read_end = off.saturating_add(len as u64).min(eff_size);
        let out_len = usize::try_from(read_end - off)
            .map_err(|_| Error::new(ErrorKind::InvalidArgument, "read window overflows usize"))?;
        let mut out = vec![0u8; out_len];

        // Fill committed verified bytes for the portion still surviving before `base_valid_end`.
        if !base_reset
            && off < base_valid_end
            && let Some(manifest) = base_opt
        {
            let take_end = read_end.min(base_valid_end);
            let take_len = usize::try_from(take_end - off).unwrap_or(0);
            let committed_slice = self.read_manifest_slice(manifest, off, take_len)?;
            if let Some(dst) = out.get_mut(..committed_slice.len()) {
                dst.copy_from_slice(&committed_slice);
            }
        }
        // Replay staged edits onto `out` (handling truncate-then-extend zeroing accurately).
        let mut cur_len = base_opt.as_ref().map_or(0, |m| m.file_size);
        for e in edits {
            match e {
                PendingEdit::CreateEmpty { .. } => {
                    out.fill(0);
                    cur_len = 0;
                }
                PendingEdit::Truncate { size } => {
                    if *size < cur_len && *size < read_end {
                        let clear_from = usize::try_from(size.saturating_sub(off)).unwrap_or(0);
                        if let Some(tail) = out.get_mut(clear_from..) {
                            tail.fill(0);
                        }
                    }
                    cur_len = *size;
                }
                PendingEdit::Write { offset, bytes } => {
                    let w_end = offset.saturating_add(bytes.len() as u64);
                    if w_end > off && *offset < read_end {
                        let c_start = (*offset).max(off);
                        let c_end = w_end.min(read_end);
                        let src_off = usize::try_from(c_start - *offset).unwrap_or(0);
                        let dst_off = usize::try_from(c_start - off).unwrap_or(0);
                        let count = usize::try_from(c_end - c_start).unwrap_or(0);
                        if let (Some(dst), Some(src)) = (
                            out.get_mut(dst_off..dst_off + count),
                            bytes.get(src_off..src_off + count),
                        ) {
                            dst.copy_from_slice(src);
                        }
                    }
                    cur_len = cur_len.max(w_end);
                }
                PendingEdit::PunchHole { offset, len } => {
                    let p_end = offset.saturating_add(*len).min(cur_len);
                    if p_end > off && *offset < read_end && p_end > *offset {
                        let c_start = (*offset).max(off);
                        let c_end = p_end.min(read_end);
                        let dst_off = usize::try_from(c_start - off).unwrap_or(0);
                        let count = usize::try_from(c_end - c_start).unwrap_or(0);
                        if let Some(dst) = out.get_mut(dst_off..dst_off + count) {
                            dst.fill(0);
                        }
                    }
                }
            }
        }
        Ok(out)
    }

    fn encode_manifest_for_kv(&self, ino: InodeId, manifest: &Manifest) -> Result<Vec<u8>> {
        let plain = manifest.encode();
        if let Some(c) = &self.crypto {
            let kv_key = manifest_key(ino, 0);
            c.with_rng(|rng| {
                seal_meta_value(c.dataset_subkeys(), c.dataset_id(), &kv_key, &plain, rng)
            })
        } else {
            Ok(plain)
        }
    }
}

/// Largest range of a file that merged writes load at once (small in unit tests, to reach it).
const MAX_MERGE: u64 = if cfg!(test) { 96 << 10 } else { 64 << 20 };

/// Writes in log order whose ranges, widened to the chunks they cut, overlap.
struct WriteGroup<'a> {
    start: u64,
    end: u64,
    writes: Vec<(u64, &'a [u8])>,
}

impl<'a> WriteGroup<'a> {
    /// The parts of the writes inside `[from, to)`, in log order.
    fn within(&self, from: u64, to: u64) -> Vec<Part<'a>> {
        let cut = |&(offset, bytes): &Part<'a>| {
            let end = offset.checked_add(bytes.len() as u64)?;
            let start = offset.max(from);
            let first = usize::try_from(start.checked_sub(offset)?).ok()?;
            let after = usize::try_from(end.min(to).checked_sub(offset)?).ok()?;
            let part = bytes.get(first..after).filter(|p| !p.is_empty())?;
            Some((start, part))
        };
        self.writes.iter().filter_map(cut).collect()
    }

    /// Whether `written`, the sorted separate ranges of the writes, has all of `[from, to)` that
    /// lies inside the group.
    fn covers(&self, written: &[(u64, u64)], from: u64, to: u64) -> bool {
        let (from, to) = (from.max(self.start), to.min(self.end));
        let after = written.partition_point(|(start, _)| *start <= from);
        after
            .checked_sub(1)
            .and_then(|i| written.get(i))
            .is_some_and(|(_, end)| *end >= to)
    }

    /// Cuts a group that is too long for one buffer at every [`MAX_MERGE`] bytes of the file. The
    /// parts write different bytes, so their order does not matter, and a chunk is made again at
    /// most once per part that touches it, however many writes there are.
    fn windows(self) -> Vec<Self> {
        if self.writes.len() < 2 || self.end - self.start <= MAX_MERGE {
            return vec![self];
        }
        let mut parts: BTreeMap<u64, Self> = BTreeMap::new();
        for (mut offset, mut bytes) in self.writes {
            while !bytes.is_empty() {
                let index = (offset - self.start) / MAX_MERGE;
                let start = self.start + index * MAX_MERGE;
                let room = usize::try_from(start + MAX_MERGE - offset).unwrap_or(usize::MAX);
                let (now, rest) = bytes.split_at(room.min(bytes.len()));
                parts
                    .entry(index)
                    .or_insert_with(|| Self {
                        start,
                        end: start.saturating_add(MAX_MERGE).min(self.end),
                        writes: Vec::new(),
                    })
                    .writes
                    .push((offset, now));
                offset += now.len() as u64;
                bytes = rest;
            }
        }
        parts.into_values().collect()
    }
}

/// Written bytes and their offset in the file.
type Part<'a> = (u64, &'a [u8]);

/// What is known of a chunk under a group of writes: its range in the file and its bytes, if it
/// can be read.
type ChunkBytes = (u64, u64, Option<Vec<u8>>);

/// Splits the parts into sets that cover one range each without a gap, keeping the log order.
fn touching<'a>(parts: &[Part<'a>]) -> Vec<Vec<Part<'a>>> {
    let mut sorted: Vec<(usize, Part<'a>)> = parts.iter().copied().enumerate().collect();
    sorted.sort_by_key(|(_, (offset, _))| *offset);
    let mut sets: Vec<Vec<(usize, Part<'a>)>> = Vec::new();
    let mut covered = 0;
    for part in sorted {
        let (offset, bytes) = part.1;
        match sets.last_mut() {
            Some(set) if offset <= covered => set.push(part),
            _ => sets.push(vec![part]),
        }
        covered = covered.max(offset + bytes.len() as u64);
    }
    for set in &mut sets {
        set.sort_by_key(|(place, _)| *place);
    }
    sets.into_iter()
        .map(|set| set.into_iter().map(|(_, part)| part).collect())
        .collect()
}

/// The range from the first to the last byte of the parts.
fn range_of(parts: &[Part<'_>]) -> Option<(u64, u64)> {
    let start = parts.iter().map(|(o, _)| *o).min()?;
    let end = parts.iter().map(|(o, b)| o + b.len() as u64).max()?;
    Some((start, end))
}

/// One write with the effect of all `parts`, given in log order. Bytes between them come from
/// `chunks`, which must all be readable there, and are zero in holes.
fn merge_parts(parts: &[Part<'_>], chunks: &[ChunkBytes]) -> Result<Option<PendingEdit>> {
    let outside = || Error::new(ErrorKind::Corrupt, "merged bytes outside their range");
    let Some((start, end)) = range_of(parts) else {
        return Ok(None);
    };
    let mut merged = vec![0u8; usize::try_from(end - start).map_err(|_| outside())?];
    let mut put = |offset: u64, bytes: &[u8]| {
        let at = usize::try_from(offset.checked_sub(start)?).ok()?;
        merged
            .get_mut(at..at.checked_add(bytes.len())?)?
            .copy_from_slice(bytes);
        Some(())
    };
    for (offset, _, plain) in chunks {
        let Some(plain) = plain else { continue };
        let first = usize::try_from(start.saturating_sub(*offset)).map_err(|_| outside())?;
        let after = usize::try_from(end.saturating_sub(*offset)).map_err(|_| outside())?;
        // Nothing for a chunk that lies outside.
        if let Some(part) = plain
            .get(first..after.min(plain.len()))
            .filter(|p| !p.is_empty())
        {
            put(offset + first as u64, part).ok_or_else(outside)?;
        }
    }
    for (offset, bytes) in parts {
        put(*offset, bytes).ok_or_else(outside)?;
    }
    Ok(Some(PendingEdit::Write {
        offset: start,
        bytes: merged.into(),
    }))
}

/// A write as `(place in the log, offset, bytes)`.
type SeqWrite<'a> = (usize, u64, &'a [u8]);

/// Splits a run of writes into groups; two groups never touch the same chunk, so their order does
/// not matter.
fn group_writes<'a>(m: &Manifest, run: &'a [PendingEdit]) -> Result<Vec<WriteGroup<'a>>> {
    let overflow = || Error::new(ErrorKind::Corrupt, "extent overflow");
    let mut parts = Vec::with_capacity(run.len());
    for (seq, edit) in run.iter().enumerate() {
        let PendingEdit::Write { offset, bytes } = edit else {
            continue;
        };
        if bytes.is_empty() {
            continue;
        }
        let end = offset
            .checked_add(bytes.len() as u64)
            .ok_or_else(overflow)?;
        let chunk = |e: &&Extent| e.kind != ExtentKind::Hole;
        let cut = m.overlapping(*offset, end);
        let first = cut.iter().find(chunk);
        let start = first.map_or(*offset, |e| e.file_offset.min(*offset));
        let last = cut.iter().rfind(chunk);
        let end = match last {
            Some(e) => e.end().ok_or_else(overflow)?.max(end),
            None => end,
        };
        parts.push((start, end, seq, *offset, &**bytes));
    }
    parts.sort_unstable_by_key(|p| (p.0, p.2));
    let mut groups: Vec<(u64, u64, Vec<SeqWrite<'_>>)> = Vec::new();
    for (start, end, seq, offset, bytes) in parts {
        match groups.last_mut() {
            Some(g) if start < g.1 => {
                g.1 = g.1.max(end);
                g.2.push((seq, offset, bytes));
            }
            _ => groups.push((start, end, vec![(seq, offset, bytes)])),
        }
    }
    Ok(groups
        .into_iter()
        .map(|(start, end, mut writes)| {
            writes.sort_unstable_by_key(|w| w.0);
            WriteGroup {
                start,
                end,
                writes: writes.into_iter().map(|(_, o, b)| (o, b)).collect(),
            }
        })
        .collect())
}

/// Upper bound of what sealing and packing add to one chunk, with a whole pack's own framing.
const CHUNK_FRAMING: u64 = (HEADER_LEN
    + INNER_HEADER_LEN
    + AEAD_TAG_LEN
    + PACK_ENTRY_LEN
    + PACK_HEADER_LEN
    + PACK_FOOTER_LEN
    + 4) as u64;

impl<B: PackBackend> DataStore for ObjectData<B> {
    fn max_file_size(&self) -> u64 {
        self.max_file_size
    }

    fn uses_carve_cursor(&self) -> bool {
        true
    }

    fn load_manifests(&self, manifests: Vec<(InodeId, Vec<u8>)>) -> Result<()> {
        let mut st = self.lock()?;
        st.committed.clear();
        st.unreadable.manifests.clear();
        for (ino, raw) in manifests {
            match self.open_manifest(ino, &raw) {
                Ok(m) => {
                    st.committed.insert(ino, Arc::new(m));
                }
                // Damage in one manifest keeps one file unreadable, not the dataset closed (WP-2.5b
                // §5.4). A newer format is no damage and still refuses the open.
                Err(e) if e.kind() == ErrorKind::Corrupt && self.tier.is_degraded() => {
                    tracing::error!(inode = ino.get(), error = %e, "a chunk manifest is damaged");
                    st.unreadable.manifests.insert(ino);
                }
                Err(e) => return Err(e),
            }
        }
        self.publish_unreadable(&st);
        Ok(())
    }

    fn check_edit(&self, id: InodeId, size: u64) -> Result<()> {
        let st = self.lock()?;
        // As of the last checkpoint, without what a truncate cut off since. The edits since then can
        // take the file over the limit. That is harmless, a manifest of any size can be stored.
        let extents = st
            .committed
            .get(&id)
            .map_or(0, |m| m.extents.partition_point(|e| e.file_offset < size));
        if extents >= self.max_extents {
            return Err(Error::new(
                ErrorKind::FileTooLarge,
                "file is stored in too many pieces to take more edits",
            ));
        }
        Ok(())
    }

    fn take_manifest_updates(&self) -> Result<Vec<(InodeId, Option<Vec<u8>>)>> {
        let mut st = self.lock()?;
        Ok(std::mem::take(&mut st.manifest_updates)
            .into_iter()
            .collect())
    }

    fn matches_crypto(&self, crypto: Option<&Arc<DatasetCrypto>>) -> bool {
        match (&self.crypto, crypto) {
            (None, None) => true,
            (Some(a), Some(b)) => Arc::ptr_eq(a, b),
            _ => false,
        }
    }

    fn supports_remote_durable(&self) -> bool {
        self.remote.is_some()
    }

    fn is_remote_available(&self) -> bool {
        self.remote.as_ref().is_some_and(|r| r.is_available())
    }

    fn load_remote_packs(&self, packs: Vec<RemotePackMeta>) -> Result<()> {
        // Also without a remote attached: packs written now must not reuse the ids of remote packs
        // that a later open with the remote will see again.
        if let Some(max) = packs.iter().map(|p| p.pack_id).max() {
            self.tier.reserve_pack_ids_through(max)?;
        }
        let Some(remote) = &self.remote else {
            return Ok(());
        };
        let converted = packs
            .into_iter()
            .map(|p| DrainedPack {
                pack_id: p.pack_id,
                pack_len: p.pack_len,
                pack_hash: p.pack_hash,
                etag: p.etag,
                chunks: p
                    .chunks
                    .into_iter()
                    .map(|c| (c.address, c.offset, c.length))
                    .collect(),
            })
            .collect();
        remote.load_catalog(converted)
    }

    fn commit_remote_packs(&self, packs: Vec<RemotePackMeta>) -> Result<()> {
        let Some(remote) = &self.remote else {
            return Ok(());
        };
        let ids: Vec<u64> = packs.iter().map(|p| p.pack_id).collect();
        let converted = packs
            .into_iter()
            .map(|p| DrainedPack {
                pack_id: p.pack_id,
                pack_len: p.pack_len,
                pack_hash: p.pack_hash,
                etag: p.etag,
                chunks: p
                    .chunks
                    .into_iter()
                    .map(|c| (c.address, c.offset, c.length))
                    .collect(),
            })
            .collect();
        self.forget_damaged_rows(&ids)?;
        remote.commit_catalog(converted)
    }

    fn skip_pack_ids(&self, used: &[u64]) -> Result<()> {
        self.tier.skip_pack_ids(used)
    }

    fn spare_local_packs(
        &self,
        keep: &BTreeSet<u64>,
        live: &BTreeSet<nerofs_core::id::ChunkAddress>,
    ) -> Result<Vec<(u64, BTreeSet<nerofs_core::id::ChunkAddress>)>> {
        self.tier.spare_packs(keep, live)
    }

    fn drain_remote(&self, backlog: &mut DrainBacklog) -> Result<DrainBatch<RemotePackMeta>> {
        let Some(remote) = &self.remote else {
            return Err(Error::new(
                ErrorKind::Unsupported,
                "remote tier is not configured",
            ));
        };
        let pinned: BTreeSet<u64> = self.tier.pack_ids()?.into_iter().collect();
        let _guard = self.holds.pin_drain_packs(pinned);
        let batch = remote.drain_sealed_packs(&self.tier, self.dataset_id, backlog)?;
        Ok(DrainBatch {
            packs: batch.packs.into_iter().map(drained_to_meta).collect(),
            more: batch.more,
            error: batch.error,
        })
    }

    fn apply_remote_gc(
        &self,
        added: Vec<RemotePackMeta>,
        removed_pack_ids: Vec<u64>,
    ) -> Result<()> {
        let Some(remote) = &self.remote else {
            return Ok(());
        };
        let mut ids: Vec<u64> = added.iter().map(|p| p.pack_id).collect();
        ids.extend_from_slice(&removed_pack_ids);
        self.forget_damaged_rows(&ids)?;
        let converted = added.into_iter().map(meta_to_drained).collect();
        remote.catalog().apply_gc(converted, &removed_pack_ids)
    }

    fn gc_holds(&self) -> Option<Arc<GcHolds>> {
        Some(Arc::clone(&self.holds))
    }

    fn live_chunk_addresses(&self) -> Result<BTreeSet<nerofs_core::id::ChunkAddress>> {
        let st = self.lock()?;
        st.check_references_known()?;
        Ok(st
            .committed
            .values()
            .flat_map(|m| chunk_addresses(m))
            .collect())
    }

    fn live_among(
        &self,
        addrs: &BTreeSet<nerofs_core::id::ChunkAddress>,
    ) -> Result<BTreeSet<nerofs_core::id::ChunkAddress>> {
        if addrs.is_empty() {
            return Ok(BTreeSet::new());
        }
        let st = self.lock()?;
        st.check_references_known()?;
        Ok(st
            .committed
            .values()
            .flat_map(|m| &m.extents)
            .filter_map(|ext| ext.chunk_ref().map(|c| c.address))
            .filter(|address| addrs.contains(address))
            .collect())
    }

    fn scrub_data(&self) -> Option<&dyn ScrubData> {
        Some(self)
    }

    fn local_pack_summaries(&self) -> Result<Vec<LocalPackSummary>> {
        self.tier.pack_summaries()
    }

    fn stage_compacted_local_pack(
        &self,
        source_pack_ids: &[u64],
        live_chunks: &BTreeSet<nerofs_core::id::ChunkAddress>,
    ) -> Result<CompactionOutcome> {
        self.tier.compact_packs(source_pack_ids, live_chunks)
    }

    fn upload_chunks(
        &self,
        chunks: &BTreeSet<nerofs_core::id::ChunkAddress>,
        choose: &mut dyn FnMut(
            &BTreeSet<nerofs_core::id::ChunkAddress>,
        ) -> BTreeSet<nerofs_core::id::ChunkAddress>,
    ) -> Result<Option<RemotePackMeta>> {
        let Some(remote) = &self.remote else {
            return Err(Error::new(
                ErrorKind::Unsupported,
                "remote tier is not configured",
            ));
        };
        let pack = remote.upload_chunks(&self.tier, self.dataset_id, chunks, choose)?;
        Ok(pack.map(drained_to_meta))
    }

    fn remove_local_packs(&self, pack_ids: &[u64]) -> Result<u64> {
        self.tier.remove_packs(pack_ids)
    }

    fn remote_bridge(&self) -> Option<Arc<RemoteBridge>> {
        self.remote.clone()
    }

    fn key_context(&self) -> Option<&Arc<DatasetCrypto>> {
        self.crypto.as_ref()
    }

    fn dataset_id(&self) -> Option<DatasetId> {
        Some(self.dataset_id)
    }

    fn purge_remote(&self) -> Result<usize> {
        let Some(remote) = &self.remote else {
            return Ok(0);
        };
        remote.purge_dataset(self.dataset_id)
    }

    fn purge_local(&self) -> Result<(usize, u64)> {
        let res = self.tier.purge_all()?;
        let mut st = self.lock()?;
        st.committed.clear();
        st.staged.clear();
        st.removed.clear();
        st.manifest_updates.clear();
        st.staged_bytes = 0;
        st.unreadable = Unreadable::default();
        self.publish_unreadable(&st);
        Ok(res)
    }

    fn forget(&self, files: &BTreeSet<InodeId>) -> Result<()> {
        let mut st = self.lock()?;
        for id in files {
            st.drop_staged(*id);
            st.committed.remove(id);
            st.removed.remove(id);
            st.manifest_updates.remove(id);
            // Its rows are gone for good, so it no longer keeps garbage collection from its work.
            st.unreadable.manifests.remove(id);
            st.unreadable.stored_manifests.remove(id);
        }
        self.publish_unreadable(&st);
        Ok(())
    }

    fn punch_hole(&self, id: InodeId, off: u64, len: u64, mode: ApplyMode) -> Result<()> {
        if len == 0 {
            return Ok(());
        }
        if off.checked_add(len).is_none_or(|e| e > self.max_file_size) {
            return Err(Error::new(
                ErrorKind::InvalidArgument,
                "punch_hole range exceeds max_file_size",
            ));
        }
        let mut st = self.lock()?;
        Self::writable(&st)?;
        Self::ensure_live(&mut st, id, mode)?;
        st.staged
            .entry(id)
            .or_default()
            .push(PendingEdit::PunchHole { offset: off, len });
        Ok(())
    }

    fn allocated_ranges(&self, id: InodeId) -> Result<Vec<(u64, u64)>> {
        let (base_opt, edits) = {
            let st = self.lock()?;
            if Self::is_unknown(&st, id) {
                return Err(Self::unknown_manifest());
            }
            if !Self::is_live(&st, id) {
                return Err(Error::new(ErrorKind::NotFound, "object inode not found"));
            }
            (st.committed.get(&id).cloned(), st.staged.get(&id).cloned())
        };
        let mut segs: Vec<(u64, u64)> = Vec::new();
        if let Some(m) = base_opt {
            for ext in &m.extents {
                if ext.chunk_ref().is_some() {
                    let start = ext.file_offset;
                    let end = start.saturating_add(u64::from(ext.plain_len));
                    if end > start {
                        segs.push((start, end));
                    }
                }
            }
        }
        if let Some(edits) = edits {
            for e in edits {
                match e {
                    PendingEdit::CreateEmpty { .. } => segs.clear(),
                    PendingEdit::Truncate { size } => {
                        segs.retain_mut(|(s, e)| {
                            if *s >= size {
                                false
                            } else {
                                *e = (*e).min(size);
                                true
                            }
                        });
                    }
                    PendingEdit::Write { offset, bytes } => {
                        if !bytes.is_empty() {
                            segs.push((offset, offset.saturating_add(bytes.len() as u64)));
                        }
                    }
                    PendingEdit::PunchHole { offset, len } => {
                        let p_end = offset.saturating_add(len);
                        let mut next = Vec::with_capacity(segs.len());
                        for (s, e) in segs {
                            if e <= offset || s >= p_end {
                                next.push((s, e));
                            } else {
                                if s < offset {
                                    next.push((s, offset));
                                }
                                if e > p_end {
                                    next.push((p_end, e));
                                }
                            }
                        }
                        segs = next;
                    }
                }
            }
        }
        segs.sort_unstable();
        let mut out: Vec<(u64, u64)> = Vec::new();
        for (s, e) in segs {
            if let Some(last) = out.last_mut()
                && s <= last.0.saturating_add(last.1)
            {
                let new_end = last.0.saturating_add(last.1).max(e);
                last.1 = new_end.saturating_sub(last.0);
            } else {
                out.push((s, e.saturating_sub(s)));
            }
        }
        Ok(out)
    }

    fn inode_chunk_addresses(
        &self,
        id: InodeId,
    ) -> Result<BTreeSet<nerofs_core::id::ChunkAddress>> {
        let st = self.lock()?;
        Ok(st
            .committed
            .get(&id)
            .into_iter()
            .flat_map(|m| chunk_addresses(m))
            .collect())
    }

    fn manifest_chunk_addresses(
        &self,
        id: InodeId,
        manifest: &[u8],
    ) -> Result<BTreeSet<nerofs_core::id::ChunkAddress>> {
        Ok(chunk_addresses(&self.open_manifest(id, manifest)?).collect())
    }

    fn read_manifest(&self, id: InodeId, manifest: &[u8], off: u64, len: usize) -> Result<Vec<u8>> {
        self.read_manifest_slice(&self.open_manifest(id, manifest)?, off, len)
    }

    fn create_empty(&self, id: InodeId, domain: DomainId) -> Result<()> {
        let mut st = self.lock()?;
        Self::writable(&st)?;
        st.removed.remove(&id);
        let old = st.staged.insert(
            id,
            vec![PendingEdit::CreateEmpty {
                domain: Some(domain),
            }],
        );
        if let Some(edits) = old {
            let freed: u64 = edits
                .iter()
                .map(|e| match e {
                    PendingEdit::Write { bytes, .. } => bytes.len() as u64,
                    PendingEdit::CreateEmpty { .. }
                    | PendingEdit::Truncate { .. }
                    | PendingEdit::PunchHole { .. } => 0,
                })
                .sum();
            st.staged_bytes = st.staged_bytes.saturating_sub(freed);
        }
        Ok(())
    }

    fn write_at(&self, id: InodeId, off: u64, bytes: &[u8], mode: ApplyMode) -> Result<()> {
        let end = off
            .checked_add(bytes.len() as u64)
            .filter(|&e| e <= self.max_file_size)
            .ok_or_else(|| {
                Error::new(
                    ErrorKind::InvalidArgument,
                    "object write exceeds max_file_size",
                )
            })?;
        let _ = end;
        let mut st = self.lock()?;
        Self::writable(&st)?;
        Self::ensure_live(&mut st, id, mode)?;
        // The tier's configured limit was checked before the write was acknowledged (`edit_cost`).
        st.staged_bytes = st.staged_bytes.saturating_add(bytes.len() as u64);
        st.staged.entry(id).or_default().push(PendingEdit::Write {
            offset: off,
            bytes: bytes.into(),
        });
        Ok(())
    }

    fn truncate(&self, id: InodeId, size: u64, mode: ApplyMode) -> Result<()> {
        if size > self.max_file_size {
            return Err(Error::new(
                ErrorKind::InvalidArgument,
                "object truncate exceeds max_file_size",
            ));
        }
        let mut st = self.lock()?;
        Self::writable(&st)?;
        Self::ensure_live(&mut st, id, mode)?;
        st.staged
            .entry(id)
            .or_default()
            .push(PendingEdit::Truncate { size });
        Ok(())
    }

    fn remove(&self, id: InodeId, mode: ApplyMode) -> Result<()> {
        let mut st = self.lock()?;
        Self::writable(&st)?;
        if !Self::is_live(&st, id) && !Self::is_unknown(&st, id) {
            return match mode {
                ApplyMode::Steady => Err(Error::new(
                    ErrorKind::Corrupt,
                    "object data missing for live inode on remove",
                )),
                ApplyMode::Recovery => Ok(()),
            };
        }
        st.drop_staged(id);
        st.removed.insert(id);
        Ok(())
    }

    fn read_at(&self, id: InodeId, off: u64, len: usize) -> Result<Vec<u8>> {
        if len > MAX_IO {
            return Err(Error::new(
                ErrorKind::InvalidArgument,
                "read length exceeds MAX_IO",
            ));
        }
        // The chunks are read without the lock. If the file has changed since, a collection may have
        // removed the ones it had: the new state is read then.
        let mut attempts = 0;
        loop {
            let (base, edits) = {
                let st = self.lock()?;
                if Self::is_unknown(&st, id) {
                    return Err(Self::unknown_manifest());
                }
                if !Self::is_live(&st, id) {
                    return Err(Error::new(ErrorKind::NotFound, "object inode not found"));
                }
                (st.committed.get(&id).cloned(), st.staged.get(&id).cloned())
            };
            attempts += 1;
            match self.read_from(base.as_deref(), edits.as_deref(), off, len) {
                Err(e)
                    if attempts < MAX_OVERTAKEN_READS
                        && matches!(e.kind(), ErrorKind::Corrupt | ErrorKind::NotFound)
                        && !same(self.lock()?.committed.get(&id), base.as_ref()) => {}
                other => return other,
            }
        }
    }

    fn size(&self, id: InodeId) -> Result<Option<u64>> {
        let st = self.lock()?;
        if Self::is_unknown(&st, id) {
            return Err(Self::unknown_manifest());
        }
        Ok(Self::logical_size(&st, id))
    }

    fn sync_dirty(&self) -> Result<()> {
        let (dirty_inodes, removed_inodes, base_manifests) = {
            let st = self.lock()?;
            Self::writable(&st)?;
            if st.staged.is_empty() && st.removed.is_empty() {
                return Ok(());
            }
            let dirty: Vec<(InodeId, Vec<PendingEdit>)> = st
                .staged
                .iter()
                .map(|(&id, ops)| (id, ops.clone()))
                .collect();
            let removed: Vec<InodeId> = st.removed.iter().copied().collect();
            let bases: BTreeMap<InodeId, Arc<Manifest>> = dirty
                .iter()
                .filter_map(|(id, _)| st.committed.get(id).cloned().map(|m| (*id, m)))
                .collect();
            (dirty, removed, bases)
        };

        // Carve pass (Q2-30): re-chunk and seal fresh NFCE envelopes before updating manifests.
        // Pin all newly produced chunk addresses until manifests are committed (`WP-2.2b`).
        let mut new_manifests: Vec<(InodeId, Manifest, Vec<u8>)> =
            Vec::with_capacity(dirty_inodes.len());
        let mut carved_addrs = BTreeSet::new();
        let mut pin_guards: Vec<CarveHoldGuard> = Vec::new();
        let mut staged_res: Result<()> = Ok(());
        for (ino, edits) in &dirty_inodes {
            if self.crypto.is_some()
                && !base_manifests.contains_key(ino)
                && matches!(
                    edits.first(),
                    Some(PendingEdit::CreateEmpty { domain: None })
                )
            {
                // A replayed record found no file, and no later record created or removed it. The
                // manifest is lost and so is the domain: no key may be guessed for these bytes.
                staged_res = Err(Error::new(
                    ErrorKind::Corrupt,
                    format!("manifest missing for live file {ino} of an encrypted dataset"),
                ));
                break;
            }
            let mut m = base_manifests.get(ino).map_or_else(
                || {
                    Manifest::empty(
                        *ino,
                        Generation::INITIAL,
                        self.default_domain(),
                        self.policy.id(),
                    )
                },
                |m| (**m).clone(),
            );
            if let Err(e) =
                self.apply_edits_to_manifest(&mut m, edits, &mut pin_guards, &mut Lost::new())
            {
                staged_res = Err(e);
            }
            if staged_res.is_ok() {
                staged_res = m.finish();
            }
            if staged_res.is_err() {
                break;
            }
            for ext in &m.extents {
                if let Some(ChunkRef { address, .. }) = ext.chunk_ref() {
                    carved_addrs.insert(address);
                }
            }
            let encoded = match self.encode_manifest_for_kv(*ino, &m) {
                Ok(b) => b,
                Err(e) => {
                    staged_res = Err(e);
                    break;
                }
            };
            new_manifests.push((*ino, m, encoded));
        }
        // Keep per-chunk guards alive until `st.committed` is updated below (G2 Important #3).
        let _carve_guard = self.holds.pin_carve_chunks(carved_addrs);
        let _per_chunk_guards = pin_guards;

        if let Err(e) = staged_res {
            let mut st = self.lock()?;
            st.failed = true;
            return Err(e);
        }

        // INV-5: packs are written and durably fsynced BEFORE manifests are exposed for commit.
        if let Err(e) = self.tier.sync() {
            let mut st = self.lock()?;
            st.failed = true;
            return Err(e);
        }

        let mut st = self.lock()?;
        for ino in removed_inodes {
            st.committed.remove(&ino);
            st.removed.remove(&ino);
            st.unreadable.manifests.remove(&ino);
            st.unreadable.stored_manifests.remove(&ino);
            st.manifest_updates.insert(ino, None);
        }
        for (ino, m, encoded) in new_manifests {
            st.committed.insert(ino, Arc::new(m));
            st.unreadable.manifests.remove(&ino);
            st.unreadable.stored_manifests.remove(&ino);
            st.manifest_updates.insert(ino, Some(encoded));
        }
        st.staged.clear();
        st.staged_bytes = 0;
        self.publish_unreadable(&st);
        Ok(())
    }

    fn host_room(&self) -> Result<Option<HostRoom>> {
        self.tier.host_room()
    }

    fn rewrites_chunks(&self) -> bool {
        true
    }

    fn chunk_list_room(&self, id: InodeId, size: u64) -> Result<u64> {
        let extents = {
            let st = self.lock()?;
            let list = st.committed.get(&id);
            list.map_or(0, |m| m.extents.partition_point(|e| e.file_offset < size))
        };
        let bytes = (extents as u64).saturating_mul(MAX_EXTENT_LEN as u64);
        Ok(manifest_room(
            bytes.saturating_add(MANIFEST_HEADER_LEN as u64),
        ))
    }

    fn hole_list_room(&self, len: u64) -> u64 {
        manifest_room((len / u64::from(u32::MAX)).saturating_mul(HOLE_EXTENT_LEN as u64))
    }

    /// A chunk is never changed in place: an edit seals its new bytes together with what stays of
    /// the chunks it cuts, and the old chunks go only with a later collection.
    fn edit_cost(&self, edit: &DataEdit) -> u64 {
        let max_chunk = self.policy.max_chunk() as u64;
        let min_chunk = self.policy.bounds().map_or(max_chunk, |b| b.0 as u64);
        let cut_left = edit.start > 0 && edit.start < edit.old_size;
        let cut_right = edit.end < edit.old_size;
        let kept = (u64::from(cut_left) + u64::from(cut_right))
            .saturating_mul(max_chunk.min(edit.old_size));
        let plain = edit.payload.saturating_add(kept);
        if plain == 0 {
            return 0;
        }
        // The last chunk of each run may be shorter than the minimum.
        let chunks = plain / min_chunk + 3;
        plain.saturating_add(chunks.saturating_mul(CHUNK_FRAMING))
    }

    fn space(&self) -> Result<DataSpace> {
        let total = self.tier.capacity_bytes();
        let used = self
            .tier
            .used_bytes()?
            .saturating_add(self.lock()?.staged_bytes);
        let mut free = total.saturating_sub(used);
        // The host file system may have less room than the configured limit.
        if let Some(host) = self.tier.host_room()? {
            free = free.min(host.avail_bytes);
        }
        let files = self.lock()?.committed.len() as u64;
        Ok(DataSpace {
            total_bytes: total,
            free_bytes: free,
            avail_bytes: free,
            total_files: REPORTED_FILE_SLOTS,
            free_files: REPORTED_FILE_SLOTS.saturating_sub(files),
            avail_files: REPORTED_FILE_SLOTS.saturating_sub(files),
        })
    }
}

/// Every chunk address a manifest refers to, slices of damaged chunks included.
fn chunk_addresses(m: &Manifest) -> impl Iterator<Item = nerofs_core::id::ChunkAddress> + '_ {
    m.extents
        .iter()
        .filter_map(|ext| ext.chunk_ref().map(|c| c.address))
}

fn drained_to_meta(p: DrainedPack) -> RemotePackMeta {
    RemotePackMeta {
        pack_id: p.pack_id,
        pack_len: p.pack_len,
        pack_hash: p.pack_hash,
        etag: p.etag,
        chunks: p
            .chunks
            .into_iter()
            .map(|(address, offset, length)| RemoteChunkSpan {
                address,
                offset,
                length,
            })
            .collect(),
    }
}

fn meta_to_drained(p: RemotePackMeta) -> DrainedPack {
    DrainedPack {
        pack_id: p.pack_id,
        pack_len: p.pack_len,
        pack_hash: p.pack_hash,
        etag: p.etag,
        chunks: p
            .chunks
            .into_iter()
            .map(|c| (c.address, c.offset, c.length))
            .collect(),
    }
}
