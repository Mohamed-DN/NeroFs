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
//!   [`LocalTier`] capacity (`ErrorKind::NoSpace`, never drops).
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
use nerofs_core::{Error, ErrorKind, Result};
use nerofs_metadata::schema::{
    RemoteChunkSpan, RemotePackMeta, manifest_key, parse_manifest_key, seal_meta_value,
};
use nerofs_storage::object::cdc::{ChunkPolicy, FastCdc};
use nerofs_storage::object::gc::{CarveHoldGuard, GcHolds};
use nerofs_storage::object::manifest::{ChunkRef, Extent, ExtentKind, Manifest, ReadSpan};
use nerofs_storage::object::pack::PACK_ENTRY_LEN;
use nerofs_storage::object::remote_tier::{DrainedPack, RemoteBridge};
use nerofs_storage::object::tier::{CompactedLocalPack, LocalPackSummary, LocalTier, PackBackend};

use crate::crypto::DatasetCrypto;
use crate::data::{ApplyMode, DataSpace, DataStore, MAX_IO, RemoteDrain};
use crate::data_scrub::{ScrubData, Unreadable};

mod scrub;

/// Default maximum logical file size for the object plane (16 TiB, matching ext4).
pub const DEFAULT_OBJECT_MAX_FILE_SIZE: u64 = 16 * 1024 * 1024 * 1024 * 1024;
/// A file with this many extents takes no more edits. Each edit walks all of them when it is carved,
/// also after a crash, and the manifest is in memory several times (up to 90 MB each) while it is
/// written. As each write is carved on its own, this also bounds the size of a file: about 1 TiB in
/// writes of 1 MiB, 4 GiB in writes of 4 KiB.
const MAX_EDITABLE_EXTENTS: usize = 1 << 20;
/// Fixed file-slot count reported in `DataSpace`.
const REPORTED_FILE_SLOTS: u64 = 1 << 24;

#[derive(Debug, Clone)]
enum PendingEdit {
    /// `None` if a replayed record touches a file that is not there (see `ensure_live`).
    CreateEmpty {
        domain: Option<DomainId>,
    },
    Write {
        offset: u64,
        bytes: Vec<u8>,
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
    committed: BTreeMap<InodeId, Manifest>,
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

    fn collect_prefetch_addrs(
        manifest: &Manifest,
        after_addr: nerofs_core::id::ChunkAddress,
        count: usize,
    ) -> Vec<nerofs_core::id::ChunkAddress> {
        if count == 0 {
            return Vec::new();
        }
        let mut out = Vec::with_capacity(count);
        let mut seen = BTreeSet::new();
        let mut found = false;
        for ext in &manifest.extents {
            if let Some(ChunkRef { address, .. }) = ext.chunk_ref() {
                if !found {
                    if address == after_addr {
                        found = true;
                    }
                    continue;
                }
                if seen.insert(address) {
                    out.push(address);
                    if out.len() >= count {
                        break;
                    }
                }
            }
        }
        out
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
        Ok(self.lock()?.committed.get(&id).cloned())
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
                    let prefetch = Self::collect_prefetch_addrs(manifest, address, prefetch_count);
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
            let staged_addr = self.tier.stage_chunk(env)?;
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
    ) -> Result<Option<Vec<u8>>> {
        let c = ext.chunk_ref().ok_or_else(|| {
            Error::new(
                ErrorKind::InvalidArgument,
                "extent is not backed by a chunk",
            )
        })?;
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
                for ext in &m.extents {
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
                let plain = self.read_extent_for_carve(m.inode, domain, &ext)?;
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
                for ext in &m.extents {
                    let ext_end = ext
                        .end()
                        .ok_or_else(|| Error::new(ErrorKind::Corrupt, "extent overflow"))?;
                    if ext_end <= p_start || ext.file_offset >= p_end || ext.chunk_ref().is_none() {
                        continue;
                    }
                    let need_left = ext.file_offset < p_start;
                    let need_right = ext_end > p_end;
                    if !need_left && !need_right {
                        continue;
                    }
                    let plain = self.read_extent_for_carve(m.inode, domain, ext)?;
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
                for ext in &m.extents {
                    let ext_end = ext
                        .end()
                        .ok_or_else(|| Error::new(ErrorKind::Corrupt, "extent overflow"))?;
                    if ext_end <= w_start || ext.file_offset >= w_end || ext.chunk_ref().is_none() {
                        continue;
                    }
                    let need_left = ext.file_offset < w_start;
                    let need_right = ext_end > w_end;
                    if !need_left && !need_right {
                        continue;
                    }
                    if let Some(pt) = self.read_extent_for_carve(m.inode, domain, ext)? {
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
            match self.decode_manifest(ino, &raw) {
                Ok(m) => {
                    st.committed.insert(ino, m);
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

    fn drain_remote(&self) -> Result<RemoteDrain> {
        let Some(remote) = &self.remote else {
            return Err(Error::new(
                ErrorKind::Unsupported,
                "remote tier is not configured",
            ));
        };
        let pinned: BTreeSet<u64> = self.tier.pack_ids()?.into_iter().collect();
        let _guard = self.holds.pin_drain_packs(pinned);
        // Draining deletes nothing, so what is known can be uploaded; `W` stays where it is while
        // something is unreadable.
        let barred = self.barred_domains()?;
        let (live, known) = {
            let st = self.lock()?;
            let live = st.uses_outside(&barred).map(|u| u.address).collect();
            (live, st.check_references_known())
        };
        let drained = remote.drain_sealed_packs(&self.tier, self.dataset_id, &live)?;
        let lost = (!drained.blocked.is_empty()).then(|| {
            Error::new(
                ErrorKind::Corrupt,
                format!(
                    "{} live chunks have no verified copy to upload; remote durability is on hold",
                    drained.blocked.len()
                ),
            )
        });
        Ok(RemoteDrain {
            packs: drained.packs.into_iter().map(drained_to_meta).collect(),
            incomplete: drained.interrupted.or(lost).or(known.err()),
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
        Ok(st.chunk_uses().map(|u| u.address).collect())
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
    ) -> Result<Option<CompactedLocalPack>> {
        self.tier.stage_compacted_pack(source_pack_ids, live_chunks)
    }

    fn upload_remote_pack(&self, pack_id: u64) -> Result<RemotePackMeta> {
        let Some(remote) = &self.remote else {
            return Err(Error::new(
                ErrorKind::Unsupported,
                "remote tier is not configured",
            ));
        };
        let _guard = self.holds.pin_drain_packs(BTreeSet::from([pack_id]));
        let bytes = self.tier.read_raw_pack(pack_id)?;
        let drained = remote
            .upload_and_verify_pack(self.dataset_id, pack_id, &bytes)
            .or_else(|e| {
                if e.kind() == ErrorKind::AlreadyExists {
                    remote.skip_taken_pack_ids(&self.tier, self.dataset_id)?;
                }
                Err(e)
            })?;
        Ok(drained_to_meta(drained))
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
        let mut out = BTreeSet::new();
        if let Some(m) = st.committed.get(&id) {
            for ext in &m.extents {
                if let Some(ChunkRef { address, .. }) = ext.chunk_ref() {
                    out.insert(address);
                }
            }
        }
        Ok(out)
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
        let used = self.tier.used_bytes()?;
        let min_framing = (HEADER_LEN + INNER_HEADER_LEN + AEAD_TAG_LEN + PACK_ENTRY_LEN) as u64;
        let projected = used
            .saturating_add(st.staged_bytes)
            .saturating_add(bytes.len() as u64)
            .saturating_add(min_framing);
        if projected > self.tier.capacity_bytes() {
            return Err(Error::new(
                ErrorKind::NoSpace,
                "local object tier capacity exhausted",
            ));
        }
        st.staged_bytes = st.staged_bytes.saturating_add(bytes.len() as u64);
        st.staged.entry(id).or_default().push(PendingEdit::Write {
            offset: off,
            bytes: bytes.to_vec(),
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
        if let Some(edits) = st.staged.remove(&id) {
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
        let Some(edits) = edits else {
            let manifest = base_opt.ok_or_else(|| {
                Error::new(
                    ErrorKind::Corrupt,
                    "live object inode has no manifest (INV-3)",
                )
            })?;
            return self.read_manifest_slice(&manifest, off, len);
        };
        if len == 0 {
            return Ok(Vec::new());
        }
        // Compute effective logical size and apply staged edits over the requested read window.
        let mut eff_size = base_opt.as_ref().map_or(0, |m| m.file_size);
        let mut base_valid_end = eff_size;
        let mut base_reset = base_opt.is_none();
        for e in &edits {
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
            && let Some(manifest) = &base_opt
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
        for e in &edits {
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
            let bases: BTreeMap<InodeId, Manifest> = dirty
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
            let mut m = base_manifests.get(ino).cloned().unwrap_or_else(|| {
                Manifest::empty(
                    *ino,
                    Generation::INITIAL,
                    self.default_domain(),
                    self.policy.id(),
                )
            });
            for edit in edits {
                if let Err(e) = self.apply_edit_to_manifest(&mut m, edit, &mut pin_guards) {
                    staged_res = Err(e);
                    break;
                }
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
            st.committed.insert(ino, m);
            st.unreadable.manifests.remove(&ino);
            st.unreadable.stored_manifests.remove(&ino);
            st.manifest_updates.insert(ino, Some(encoded));
        }
        st.staged.clear();
        st.staged_bytes = 0;
        self.publish_unreadable(&st);
        Ok(())
    }

    fn space(&self) -> Result<DataSpace> {
        let total = self.tier.capacity_bytes();
        let used = self
            .tier
            .used_bytes()?
            .saturating_add(self.lock()?.staged_bytes);
        let free = total.saturating_sub(used);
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

/// Helper used by `vfs::recovery` to decode an `M` prefix key (`M ‖ ino ‖ offset`).
pub(crate) fn decode_manifest_kv_key(key: &[u8]) -> Result<(InodeId, u64)> {
    parse_manifest_key(key)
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
