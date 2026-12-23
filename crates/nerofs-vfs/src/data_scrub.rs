// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Mohamed-DN and NeroFS contributors
// Additional permission under AGPL-3.0 section 7: NeroFS Plugin Exception 1.0 (LICENSE-EXCEPTION.md)

//! What scrub and repair need from a data store that keeps checksummed chunks (WP-2.5b).

use std::collections::BTreeSet;

use nerofs_core::Result;
use nerofs_core::id::{ChunkAddress, InodeId};
use nerofs_metadata::schema::RemotePackMeta;
use nerofs_storage::object::repair::{LiveNow, PackEvacuation, ReservedBytes};
use nerofs_storage::object::scrub::{ScrubBudget, ScrubCursor, ScrubFinding, ScrubStep};
use nerofs_storage::object::tier::QuarantinedPack;

/// Stored metadata of the data plane that cannot be decoded.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Unreadable {
    /// Files whose manifest is unknown. Reading them fails, and the chunks they refer to are not
    /// known either, so nothing may be deleted for lack of a reference.
    pub manifests: BTreeSet<InodeId>,
    /// Files whose stored manifest is damaged while the one in memory is intact.
    pub stored_manifests: BTreeSet<InodeId>,
    /// Remote packs whose catalog row is damaged.
    pub catalog_rows: BTreeSet<u64>,
}

impl Unreadable {
    /// Whether everything could be decoded.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.manifests.is_empty()
            && self.stored_manifests.is_empty()
            && self.catalog_rows.is_empty()
    }
}

/// A byte range of a file that refers to a chunk.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct ChunkUse {
    /// The chunk.
    pub address: ChunkAddress,
    /// The file.
    pub ino: InodeId,
    /// First byte.
    pub offset: u64,
    /// Length in bytes.
    pub len: u64,
}

/// What to commit for the repair of a remote pack.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RemoteReplacement {
    /// The replacement, uploaded and verified.
    pub added: Option<RemotePackMeta>,
    /// The damaged pack, if nothing live depends on it any more.
    pub removed: Vec<u64>,
    /// Live chunks without any verified copy.
    pub unrecoverable: Vec<ChunkAddress>,
    /// Two reads of the object differed. Nothing was written.
    pub unstable: bool,
}

/// Scrub and repair of a data store with checksummed chunks. Implemented by
/// [`ObjectData`](crate::data_object::ObjectData); Native File Mode has no checksums to compare.
///
/// The errors are those of the storage functions behind each method.
#[allow(clippy::missing_errors_doc, reason = "stated once for the whole trait")]
pub trait ScrubData {
    /// Whether damaged metadata of single files and packs is contained instead of refusing the open:
    /// the store is over a tier from
    /// [`LocalTier::open_degraded`](nerofs_storage::object::tier::LocalTier::open_degraded).
    fn is_degraded_open(&self) -> bool;
    /// Starts a pass over the local packs.
    fn begin_local_scrub(&self) -> Result<ScrubCursor>;
    /// Checks the next part of the local packs.
    fn scrub_local(&self, cursor: ScrubCursor, budget: ScrubBudget) -> Result<ScrubStep>;
    /// Local packs that disagree with the catalog record of the same id. No I/O.
    fn compare_with_catalog(&self) -> Result<Vec<ScrubFinding>>;
    /// Starts a pass over the committed remote packs; `None` without a remote tier.
    fn begin_remote_scrub(&self) -> Result<Option<ScrubCursor>>;
    /// Checks the next remote packs, in full if `deep`.
    fn scrub_remote(
        &self,
        cursor: ScrubCursor,
        budget: ScrubBudget,
        deep: bool,
    ) -> Result<ScrubStep>;

    /// Decodes a stored manifest and returns the chunks it refers to that no tier lists.
    /// `Corrupt` if it does not decode, does not belong to `ino`, or breaks its own checks.
    fn check_manifest(&self, ino: InodeId, raw: &[u8]) -> Result<Vec<ChunkAddress>>;
    /// What a stored manifest of `ino` that a snapshot preserved refers to; nothing if its domain is
    /// sealed or erased, as in [`Self::uses_of`]. `Corrupt` if it does not decode.
    fn manifest_uses(&self, ino: InodeId, raw: &[u8]) -> Result<Vec<ChunkUse>>;
    /// `Corrupt` while something is unreadable, so that what it refers to is not known.
    fn check_references_known(&self) -> Result<()>;
    /// What could not be decoded when the dataset opened, or was found damaged since.
    fn unreadable(&self) -> Result<Unreadable>;
    /// Records that the stored manifest of `ino` is damaged.
    fn note_damaged_manifest(&self, ino: InodeId) -> Result<()>;
    /// Replaces the set of damaged catalog rows.
    fn set_damaged_catalog_rows(&self, rows: BTreeSet<u64>) -> Result<()>;
    /// Whether `ino` has data, or is known to have lost its manifest.
    fn has_file(&self, ino: InodeId) -> Result<bool>;
    /// Treats the manifest of `ino`, a file whose creation was applied, as damaged if it is missing.
    fn note_missing_manifest(&self, ino: InodeId) -> Result<()>;
    /// Deletes the stored manifest of `ino`, which is damaged or missing, with the next checkpoint.
    /// For a change to the file that cannot be applied: should the old manifest ever decode again, it
    /// would show the content from before that change.
    fn drop_unknown_manifest(&self, ino: InodeId) -> Result<()>;
    /// `Corrupt` if a change to the bytes of `ino` could not be applied, because its manifest is
    /// unknown.
    fn check_edit(&self, ino: InodeId) -> Result<()>;

    /// Every reference of the known current manifests to one of `addresses`. Those of snapshots are
    /// not among them: use `Vfs::references`. Files of sealed and erased domains
    /// are left out, here and in [`Self::known_live`]: nobody may read them any more, so a damaged chunk
    /// of theirs is no loss and must not be copied.
    fn uses_of(&self, addresses: &BTreeSet<ChunkAddress>) -> Result<Vec<ChunkUse>>;
    /// Every chunk that a known manifest refers to. Unlike
    /// [`DataStore::live_chunk_addresses`](crate::data::DataStore::live_chunk_addresses) it does not
    /// fail while a manifest is unreadable, so it must not be used to decide what to delete.
    fn known_live(&self) -> Result<BTreeSet<ChunkAddress>>;
    /// The chunks of a local or remote pack as far as they are known.
    fn pack_addresses(&self, pack_id: u64, remote: bool) -> Result<BTreeSet<ChunkAddress>>;
    /// Whether the remote catalog lists `address`.
    fn is_remote(&self, address: ChunkAddress) -> Result<bool>;
    /// Whether a local pack holds `address`, read from the medium and checked.
    fn is_intact_locally(&self, address: ChunkAddress) -> bool;
    /// Local packs that could not be opened.
    fn quarantined(&self) -> Result<Vec<QuarantinedPack>>;
    /// Bytes acknowledged and applied but not stored in packs yet.
    fn staged_bytes(&self) -> Result<u64>;

    /// Copies the live chunks out of a damaged or quarantined local pack.
    fn repair_local(
        &self,
        pack_id: u64,
        live: &BTreeSet<ChunkAddress>,
        live_now: &LiveNow<'_>,
        reserved: &ReservedBytes<'_>,
    ) -> Result<PackEvacuation>;
    /// Uploads a replacement for a damaged remote pack.
    fn repair_remote(
        &self,
        pack_id: u64,
        live: &BTreeSet<ChunkAddress>,
        live_now: &LiveNow<'_>,
    ) -> Result<RemoteReplacement>;
    /// Reads the catalog row of a remote pack back from its object.
    fn rebuild_catalog_row(&self, pack_id: u64) -> Result<RemotePackMeta>;
    /// Uploads the chunks of `live` that only the damaged object of an unlisted pack still has. Returns
    /// the new pack, if any, and whether the whole object was searched.
    fn save_unlisted_chunks(
        &self,
        pack_id: u64,
        live: &BTreeSet<ChunkAddress>,
    ) -> Result<(Option<RemotePackMeta>, bool)>;
}
