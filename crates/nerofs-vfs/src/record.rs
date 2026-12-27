// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Mohamed-DN and NeroFS contributors
// Additional permission under AGPL-3.0 section 7: NeroFS Plugin Exception 1.0 (LICENSE-EXCEPTION.md)

//! VFS journal records (`plan/phase-2/WP-2.1b.md`, `ADR-0014` D3/D6/D10): payload version 3
//! (unencrypted) and 4 (encrypted) codec and the mapping from a record to its engine and data
//! effects.
//!
//! Every payload begins with a 22-byte big-endian outer header:
//! `version(1)=3 or 4 | flags(1) (bit 0 = encrypted) | domain_id[16] | key_epoch[4]`.
//!
//! - When unencrypted (`flags == 0`), the body holds plaintext fields and `Write.data` is wrapped
//!   in an unencrypted `NFCE` chunk envelope (`AeadAlg::None`).
//! - When encrypted (`flags == 1`), names are `NFDV`-sealed (32-byte padded under the owning
//!   parent's `K_d.name`), symlink targets are `NFDV`-sealed under `K_d.data`, metadata bodies are
//!   `NFMV`-sealed under `K_ds.metadata`, and `Write.data` is sealed in an encrypted `NFCE` chunk
//!   envelope (`AeadAlg::Aes256GcmHkdfSha256`) without double encryption.
//! - Every encrypted record is sealed for one LSN: the associated data of its `NFMV` body holds the
//!   kind, domain, epoch and LSN. The sealed metadata of a WRITE also holds the address of its data
//!   envelope, which ties the data to the inode, offset, length and LSN (`ADR-0014` addendum A1).
//!   The caller appends the payload with `append_at`, so the record gets that LSN or none.
//!
//! Payload versions 1 and 2, and version 3 with the encrypted flag, are refused with
//! [`ErrorKind::UnsupportedFormat`] (`Q2-15`).
//!
//! Kinds `0x0100..=0x01FF` belong to the VFS, with subranges reserved for later Phase 2 WPs
//! (`PHASE-2-PLAN.md` Â§6 rule 1). An unknown kind in that range is
//! [`ErrorKind::UnsupportedFormat`]; a kind outside it is [`ErrorKind::Corrupt`].

use nerofs_core::crypto::{AeadAlg, SealChunkParams, open_chunk, seal_chunk};
use nerofs_core::id::{ChunkAddress, DatasetId, DomainId, InodeId, KeyEpoch, Lsn};
use nerofs_core::rand::Rng;
use nerofs_core::{Error, ErrorKind, Result};
use nerofs_metadata::acl::{Acl, MAX_ACL_BYTES};
use nerofs_metadata::erase::{DomainRoot, EraseJob, EraseState, MAX_ERASE_DOMAINS};
use nerofs_metadata::schema::{
    DOMAIN_RECORD_LEN, DomainKind, DomainRecord, DomainState, FORMAT_RECORD_LEN, FileType,
    FormatRecord, INCOMPAT_ENCRYPTED_META, INCOMPAT_NAMES_ENCRYPTED, InodeRecord,
    MAX_SYMLINK_TARGET, MAX_XATTR_NAME_LEN, MAX_XATTR_VALUE_LEN, NameBinding, ProfileRecord,
    QUOTA_LIMITS_LEN, QuotaLimits, QuotaSubject, QuotaUsage, QuotaUsageRow, RemotePackMeta,
    SCHEMA_FORMAT, SemanticProfile, UNICODE_CASEFOLD_VERSION, XattrNamespace, XattrValue,
    canonical_xattr_name, decode_usage_rows, encode_usage_rows, fold_name_bytes, open_domain_name,
    open_domain_symlink, open_domain_xattr, open_meta_value, seal_domain_name, seal_domain_symlink,
    seal_domain_xattr, seal_meta_value,
};
use nerofs_metadata::snapshot::{
    HoldMode, MAX_SNAPSHOT_NAME, SNAPSHOT_DOMAIN_LEN, SNAPSHOT_RECORD_LEN, SnapshotDomainRoot,
    SnapshotGlobal, SnapshotOrigin, SnapshotRecord, SnapshotState,
};

use crate::crypto::DatasetCrypto;

/// Payload version of unencrypted records (`WP-2.1b`).
pub const PAYLOAD_VERSION: u8 = 3;
/// Payload version of encrypted records: bound to the LSN, WRITE data to its metadata.
pub const PAYLOAD_VERSION_ENCRYPTED: u8 = 4;
/// Outer header size in bytes: `version(1) + flags(1) + domain_id(16) + key_epoch(4)`.
pub const OUTER_HEADER_LEN: usize = 22;
/// Outer header flag bit 0: payload uses schema v2 encryption (`NFMV`/`NFDV`/`NFCE`).
pub const FLAG_ENCRYPTED: u8 = 1;

/// First kind owned by the VFS.
pub const KIND_RANGE_START: u16 = 0x0100;
/// Last kind owned by the VFS.
pub const KIND_RANGE_END: u16 = 0x01FF;
/// Dataset initialisation.
pub const KIND_INIT: u16 = 0x0101;
/// Inode-id block reservation.
pub const KIND_ALLOC: u16 = 0x0102;
/// Regular file creation.
pub const KIND_CREATE: u16 = 0x0103;
/// Directory creation.
pub const KIND_MKDIR: u16 = 0x0104;
/// Name removal of a file or symbolic link.
pub const KIND_UNLINK: u16 = 0x0105;
/// Directory removal.
pub const KIND_RMDIR: u16 = 0x0106;
/// Rename, within or across directories.
pub const KIND_RENAME: u16 = 0x0107;
/// Attribute change.
pub const KIND_SETATTR: u16 = 0x0108;
/// Data write.
pub const KIND_WRITE: u16 = 0x0109;
/// Symbolic link creation.
pub const KIND_SYMLINK: u16 = 0x010A;
/// Hard link creation.
pub const KIND_LINK: u16 = 0x010B;

/// Reserved kind range for WP-2.4a (special files, xattrs, sparse).
pub const KIND_WP24A_START: u16 = 0x0110;
/// End of WP-2.4a kind range.
pub const KIND_WP24A_END: u16 = 0x011F;
/// Special file creation (`FIFO`, `Socket`, gated `CharDevice`/`BlockDevice`, `PC-64`).
pub const KIND_MKNOD: u16 = 0x0110;
/// Set extended attribute (`PC-50`, `T-O4`, domain-encrypted).
pub const KIND_SETXATTR: u16 = 0x0111;
/// Remove extended attribute (`PC-50`, domain-encrypted).
pub const KIND_REMOVEXATTR: u16 = 0x0112;
/// Sparse hole punch (`PC-63`).
pub const KIND_PUNCH_HOLE: u16 = 0x0113;
/// Unlink final name of an open regular file, keeping an orphan marker `Z ‖ ino` (`PC-7`).
pub const KIND_ORPHAN_UNLINK: u16 = 0x0114;
/// Reclaim an orphan inode after its last open closes or during crash recovery (`PC-7`).
pub const KIND_RECLAIM_ORPHAN: u16 = 0x0115;
/// Reserved kind range for WP-2.4b (semantic profiles).
pub const KIND_WP24B_START: u16 = 0x0120;
/// End of WP-2.4b kind range.
pub const KIND_WP24B_END: u16 = 0x012F;
/// Switch dataset semantic profile and rebuild/clear casefold index `C` (`WP-2.4b`, `PC-14`).
pub const KIND_SET_PROFILE: u16 = 0x0120;
/// Casefold replacing rename where replaced entry's stored spelling differs from `dst_name`
/// (`WP-2.4b`, `PC-11..PC-13`).
pub const KIND_CASEFOLD_RENAME: u16 = 0x0121;
/// Reserved kind range for WP-2.4c (ACLs).
pub const KIND_WP24C_START: u16 = 0x0130;
/// End of WP-2.4c kind range.
pub const KIND_WP24C_END: u16 = 0x013F;
/// Set or replace the ACL of an inode together with its derived mode (`WP-2.4c`, `PC-40`).
pub const KIND_SET_ACL: u16 = 0x0130;
/// Remove the ACL of an inode; its mode bits are authoritative again (`WP-2.4c`, `PC-40`).
pub const KIND_DELETE_ACL: u16 = 0x0131;
/// Attribute change that also rewrites an existing ACL (chmod, R-2.4c-4, R-2.4c-9).
pub const KIND_SETATTR_ACL: u16 = 0x0132;
/// Creation of an inode that inherits an ACL (`WP-2.4c`, `PC-43`).
pub const KIND_CREATE_WITH_ACL: u16 = 0x0133;
/// Reserved kind range for WP-2.5a (quotas).
pub const KIND_WP25A_START: u16 = 0x0140;
/// Turn quota accounting on or off, or recount it (`WP-2.5a`).
pub const KIND_SET_QUOTA_ACCOUNTING: u16 = 0x0140;
/// Set or remove the quota limits of one subject (`WP-2.5a`).
pub const KIND_SET_QUOTA: u16 = 0x0141;
/// A record that changes quota counters, with their values after it (`WP-2.5a`).
pub const KIND_CHARGED: u16 = 0x0142;
/// End of WP-2.5a kind range.
pub const KIND_WP25A_END: u16 = 0x014F;
/// Reserved kind range for WP-2.5c (snapshots).
pub const KIND_WP25C_START: u16 = 0x0150;
/// End of WP-2.5c kind range.
pub const KIND_WP25C_END: u16 = 0x015F;
/// Take a metadata snapshot (`WP-2.5c`, `ADR-0016`).
pub const KIND_SNAPSHOT_CREATE: u16 = 0x0150;
/// Delete a metadata snapshot; its rows are cleaned up later (`WP-2.5c`).
pub const KIND_SNAPSHOT_DELETE: u16 = 0x0151;
/// Begin the restore of a metadata snapshot (`WP-2.5c`).
pub const KIND_SNAPSHOT_RESTORE: u16 = 0x0152;
/// Store the Merkle root of a metadata snapshot (`WP-2.5c`, I-01).
pub const KIND_SNAPSHOT_SEAL: u16 = 0x0153;
/// Take a snapshot out of the schedule that took it, or give it back (`WP-3-SNAPSHOTS`). `0x0154` stays free for
/// changes of a hold.
pub const KIND_SNAPSHOT_KEEP: u16 = 0x0155;
/// Largest restore epoch: it is the upper 16 bits of the reported change attribute.
pub const MAX_RESTORE_EPOCH: u32 = 0xFFFF;
/// Largest number of erase domains one [`SnapshotSeal`] can hold.
pub const MAX_SNAPSHOT_DOMAINS: usize = 65_536;
/// Reserved kind range for WP-2.5d (erase domains).
pub const KIND_WP25D_START: u16 = 0x0160;
/// End of WP-2.5d kind range.
pub const KIND_WP25D_END: u16 = 0x016F;
/// Put a directory in an erase domain of its own (`WP-2.5d`, ADR-0014 D1).
pub const KIND_SET_DOMAIN: u16 = 0x0160;
/// Request an erase; it can be cancelled until it is sealed (ADR-0014 D7).
pub const KIND_ERASE_REQUEST: u16 = 0x0161;
/// Cancel a request.
pub const KIND_ERASE_CANCEL: u16 = 0x0162;
/// Seal an erase: its domains leave the namespace for good.
pub const KIND_ERASE: u16 = 0x0163;
/// A later step of a sealed erase.
pub const KIND_ERASE_PROGRESS: u16 = 0x0164;

/// Whether a record of this kind can change the domain table.
pub(crate) const fn changes_domains(kind: u16) -> bool {
    kind == KIND_INIT || uses_erase_domains(kind)
}
/// Whether only a dataset with erase domains has records of this kind.
pub(crate) const fn uses_erase_domains(kind: u16) -> bool {
    kind >= KIND_SET_DOMAIN && kind <= KIND_ERASE_PROGRESS
}
/// Reserved kind range for WP-2.2a/2.2b (remote tier, GC).
pub const KIND_WP22_START: u16 = 0x0170;
/// End of WP-2.2a/2.2b kind range.
pub const KIND_WP22_END: u16 = 0x017F;
/// Verified remote pack commit and drained LSN cursor update (`WP-2.2a`, `INV-5`).
pub const KIND_REMOTE_COMMIT: u16 = 0x0170;
/// Maximum number of remote packs recorded in a single [`RemoteCommit`] record.
pub const MAX_REMOTE_COMMIT_PACKS: usize = 4096;
/// Most encoded pack metadata put into one [`RemoteCommit`] record, unless a single pack is larger.
/// The journal refuses payloads above 16 MiB, and a refused record fails the dataset.
pub const MAX_REMOTE_COMMIT_BYTES: usize = 8 * 1024 * 1024;
/// Remote GC / compaction metadata transition (`WP-2.2b`, `INV-7`).
pub const KIND_REMOTE_GC: u16 = 0x0171;
/// Reserved kind range for replacing the contents of a file in one step and for copying by reference
/// (plan 3A.4).
pub const KIND_CONTENTS_START: u16 = 0x0180;
/// End of the range reserved for changes of whole contents.
pub const KIND_CONTENTS_END: u16 = 0x018F;
/// Maximum number of remote pack ids removed in a single [`RemoteGc`] record.
pub const MAX_REMOTE_GC_REMOVED: usize = 4096;

/// Largest data length of one `read` or `write` call (8 MiB).
pub const MAX_IO: usize = 8 * 1024 * 1024;
/// Largest data of a WRITE record: a write of [`MAX_IO`] bytes and what pads it to whole blocks of the
/// host at both ends (see `data_native`).
pub const MAX_WRITE_DATA: usize = MAX_IO + 2 * MAX_BLOCK;
/// Largest host block a write is padded to.
pub const MAX_BLOCK: usize = 64 * 1024;
/// Largest file size and largest `offset + len` of a write: 2^63 - 1.
pub const MAX_FILE_SIZE: u64 = u64::MAX >> 1;
/// Largest link count of a file (R-MB3-6).
pub const LINK_MAX: u32 = 65_000;
/// Smallest cookie of a directory entry: 0, 1 and 2 are the adapter's ("start", ".", "..").
pub const MIN_COOKIE: u64 = 3;

const NAME_MAX: usize = 255;
/// Longest usage rows field of a CHARGED record: eight 42-byte rows, their count and sealing.
const MAX_CHARGED_ROWS_WIRE: usize = 512;
const SETATTR_SIZE_BIT: u8 = 1;

/// CREATE, MKDIR and SYMLINK payload: a new child entry plus the post-images of the child and the
/// parent.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NewEntry {
    /// Parent directory.
    pub parent: InodeId,
    /// Entry name (1..=255 bytes, no NUL or `/`, not `.` or `..`).
    pub name: Vec<u8>,
    /// The new inode (never the parent or the root).
    pub child: InodeId,
    /// Inode record of the child (regular for CREATE, directory for MKDIR, symlink for SYMLINK).
    pub child_inode: InodeRecord,
    /// Inode record of the parent after the change (a directory).
    pub parent_inode: InodeRecord,
    /// The cookie of the new entry: `parent_inode.change + 1`.
    pub cookie: u64,
}

/// LINK payload: a new name for an existing file or symlink.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Link {
    /// Directory that gains the name.
    pub parent: InodeId,
    /// Entry name (1..=255 bytes, no NUL or `/`, not `.` or `..`).
    pub name: Vec<u8>,
    /// The linked inode (a non-directory).
    pub target: InodeId,
    /// Inode record of the target after the change (`nlink` at least 2).
    pub target_inode: InodeRecord,
    /// Inode record of the parent after the change (a directory).
    pub parent_inode: InodeRecord,
    /// The cookie of the new entry: `parent_inode.change + 1`.
    pub cookie: u64,
}

/// UNLINK payload: a removed name of a file or symlink, the surviving inode image when other
/// names remain, and the post-image of the parent.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Unlink {
    /// Parent directory.
    pub parent: InodeId,
    /// Entry name (1..=255 bytes, no NUL or `/`, not `.` or `..`).
    pub name: Vec<u8>,
    /// The inode the name referred to (never the parent or the root).
    pub victim: InodeId,
    /// Type of the victim (regular or symlink).
    pub victim_type: FileType,
    /// The cookie of the removed entry.
    pub cookie: u64,
    /// The victim's inode after the change when other names remain (`nlink` at least 1),
    /// `None` when this was the last name and the inode goes.
    pub survivor: Option<InodeRecord>,
    /// Inode record of the parent after the change (a directory).
    pub parent_inode: InodeRecord,
}

/// RMDIR payload: a removed directory entry plus the post-image of the parent.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Removal {
    /// Parent directory.
    pub parent: InodeId,
    /// Entry name (1..=255 bytes, no NUL or `/`, not `.` or `..`).
    pub name: Vec<u8>,
    /// The removed inode (never the parent or the root).
    pub victim: InodeId,
    /// The cookie of the removed entry.
    pub cookie: u64,
    /// Inode record of the parent after the change (a directory).
    pub parent_inode: InodeRecord,
}

/// The destination entry a RENAME replaces.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Replaced {
    /// The replaced inode.
    pub id: InodeId,
    /// The cookie of the replaced entry (its `R` key goes).
    pub cookie: u64,
    /// Type of the replaced inode.
    pub file_type: FileType,
    /// The replaced inode's image when other names remain (`nlink` at least 1), `None` when it
    /// goes with this name. Always `None` for a directory.
    pub survivor: Option<InodeRecord>,
}

/// RENAME payload (one record, atomic, PC-6).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Rename {
    /// Source directory.
    pub src_dir: InodeId,
    /// Source name.
    pub src_name: Vec<u8>,
    /// The cookie of the source entry (its `R` key goes).
    pub src_cookie: u64,
    /// Destination directory.
    pub dst_dir: InodeId,
    /// Destination name.
    pub dst_name: Vec<u8>,
    /// The cookie of the destination entry: post-image `change` of the destination directory + 1.
    pub dst_cookie: u64,
    /// The moved inode.
    pub moved: InodeId,
    /// Inode record of the moved inode after the change.
    pub moved_inode: InodeRecord,
    /// Inode record of the source directory after the change.
    pub src_dir_inode: InodeRecord,
    /// Inode record of the destination directory after the change; `None` exactly when the
    /// source and destination directory are the same (wire flag 1), `Some` otherwise (flag 0).
    pub dst_dir_inode: Option<InodeRecord>,
    /// The entry replaced at the destination, if any.
    pub replaced: Option<Replaced>,
    /// Type of the moved entry, equal to the type of `moved_inode`.
    pub entry_type: FileType,
}

/// SETATTR payload.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Setattr {
    /// The inode.
    pub id: InodeId,
    /// Inode record after the change.
    pub inode: InodeRecord,
    /// Wire flag bit 0: the size changed. The data plane then truncates or extends the file to
    /// the size of `inode`; the record carries no separate size (R-1.5-20).
    pub size_changed: bool,
}

/// WRITE payload.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Write {
    /// The file.
    pub id: InodeId,
    /// Byte offset of the first byte written.
    pub offset: u64,
    /// Inode record after the write (a regular file whose size covers the written range).
    pub inode: InodeRecord,
    /// The bytes (at most [`MAX_WRITE_DATA`]; `offset + len` at most [`MAX_FILE_SIZE`]).
    pub data: Vec<u8>,
}

/// REMOTE_COMMIT payload (`WP-2.2a`, `INV-5`): advances `W` and registers verified remote packs.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RemoteCommit {
    /// Carved LSN that is now durably stored and verified in the remote tier (`W`).
    pub drained_lsn: Lsn,
    /// Verified remote pack catalog entries committed by this record.
    pub packs: Vec<RemotePackMeta>,
}

/// REMOTE_GC payload (`WP-2.2b`, `INV-7`): atomically registers compacted remote packs and
/// removes superseded/swept remote pack ids from metadata prefix `O`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RemoteGc {
    /// Verified replacement remote packs (e.g. from compaction) added to `O`.
    pub added_packs: Vec<RemotePackMeta>,
    /// Strictly sorted, deduplicated remote pack ids removed from `O`.
    pub removed_pack_ids: Vec<u64>,
}

/// SETXATTR payload (`WP-2.4a`, `PC-50`, `T-O4`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SetXattr {
    /// Target inode.
    pub id: InodeId,
    /// Separated attribute namespace.
    pub ns: XattrNamespace,
    /// Canonical attribute name (`1..=255` bytes, no NUL; upper-cased for `Ea`).
    pub name: Vec<u8>,
    /// Attribute value bytes (`0..=64 KiB`).
    pub value: Vec<u8>,
    /// Post-image of the target inode (`change` & `ctime` bumped, `PC-60`).
    pub inode: InodeRecord,
}

/// REMOVEXATTR payload (`WP-2.4a`, `PC-50`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RemoveXattr {
    /// Target inode.
    pub id: InodeId,
    /// Separated attribute namespace.
    pub ns: XattrNamespace,
    /// Canonical attribute name.
    pub name: Vec<u8>,
    /// Post-image of the target inode (`change` & `ctime` bumped, `PC-60`).
    pub inode: InodeRecord,
}

/// PUNCH_HOLE payload (`WP-2.4a`, `PC-63`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PunchHole {
    /// Target regular file inode.
    pub id: InodeId,
    /// Starting byte offset.
    pub offset: u64,
    /// Number of bytes to punch (`> 0`).
    pub len: u64,
    /// Post-image of the target inode (`change`, `mtime`, `ctime` bumped, `PC-60`).
    pub inode: InodeRecord,
}

/// ORPHAN_UNLINK payload (`WP-2.4a`, `PC-7`): removes the last name of an open regular file while
/// retaining its inode and data under marker `Z ‖ victim` until last close or recovery.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OrphanUnlink {
    /// Parent directory.
    pub parent: InodeId,
    /// Removed entry name.
    pub name: Vec<u8>,
    /// Unlinked regular file inode id.
    pub victim: InodeId,
    /// Cookie of the removed entry.
    pub cookie: u64,
    /// Post-image of the parent directory.
    pub parent_inode: InodeRecord,
    /// Post-image of the unlinked regular file (`nlink == 0`).
    pub victim_inode: InodeRecord,
}

/// SET_ACL payload (`WP-2.4c`, `PC-40`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SetAcl {
    /// Target inode.
    pub id: InodeId,
    /// Post-image of the target inode; its nine permission bits are the ACL's mode summary.
    pub inode: InodeRecord,
    /// The new ACL.
    pub acl: Acl,
}

/// DELETE_ACL payload (`WP-2.4c`, `PC-40`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DeleteAcl {
    /// Target inode (it has an ACL).
    pub id: InodeId,
    /// Post-image of the target inode.
    pub inode: InodeRecord,
}

/// SETATTR_ACL payload: a [`Setattr`] that also replaces the inode's existing ACL (R-2.4c-9).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SetattrAcl {
    /// The attribute change.
    pub attrs: Setattr,
    /// The ACL after the change.
    pub acl: Acl,
}

/// Which creation a [`CreateWithAcl`] record is.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[repr(u8)]
pub enum CreateAclKind {
    /// Regular file.
    Create = 1,
    /// Directory.
    Mkdir = 2,
    /// Symbolic link.
    Symlink = 3,
    /// Special file.
    Mknod = 4,
}

impl CreateAclKind {
    /// The kind that creates an inode of type `t`.
    #[must_use]
    pub const fn for_type(t: FileType) -> Self {
        match t {
            FileType::Regular => Self::Create,
            FileType::Directory => Self::Mkdir,
            FileType::Symlink => Self::Symlink,
            FileType::Fifo | FileType::Socket | FileType::CharDevice | FileType::BlockDevice => {
                Self::Mknod
            }
        }
    }

    fn from_u8(raw: u8) -> Result<Self> {
        match raw {
            1 => Ok(Self::Create),
            2 => Ok(Self::Mkdir),
            3 => Ok(Self::Symlink),
            4 => Ok(Self::Mknod),
            _ => Err(corrupt("CREATE_WITH_ACL kind is not 1..=4")),
        }
    }
}

/// CREATE_WITH_ACL payload (`WP-2.4c`, `PC-43`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CreateWithAcl {
    /// What is created; it matches the type of the child image.
    pub kind: CreateAclKind,
    /// The new entry, as in the plain creation records.
    pub entry: NewEntry,
    /// The inherited ACL of the child.
    pub acl: Acl,
}

/// SET_DOMAIN payload (`WP-2.5d`): an empty directory becomes the root of a new erase domain.
///
/// The key of the new domain is in the key store before this record is logged.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SetDomain {
    /// The directory (never the root of the dataset).
    pub dir: InodeId,
    /// Its post-image, which names the new domain and the epoch of its key.
    pub inode: InodeRecord,
    /// The new row of the domain table; its parent is the domain the directory was in.
    pub row: DomainRecord,
}

/// ERASE_REQUEST, ERASE_CANCEL and ERASE_PROGRESS payload (`WP-2.5d`, ADR-0014 D7): a job after one
/// more step, with the rows of the domain table that follow it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EraseStep {
    /// The job after the step. Its state decides the kind of the record.
    pub job: EraseJob,
    /// Post-images of the rows of [`EraseJob::covered_domains`], in that order.
    pub rows: Vec<DomainRecord>,
}

/// ERASE payload: the seal. From here on nothing brings the data back.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EraseSeal {
    /// The sealed job and the rows of all its domains.
    pub step: EraseStep,
    /// Removes the directory entry of the domain root, if it still has one. The inode rows of the
    /// domain stay until the purge.
    pub entry: Option<Removal>,
}

/// A decoded VFS journal record.
#[allow(
    clippy::large_enum_variant,
    reason = "a record is built, encoded and dropped once per operation; boxing the rename variant would only add an allocation"
)]
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Record {
    /// Dataset initialisation.
    Init {
        /// Schema stamp and dataset id (the value of key `F`).
        format: FormatRecord,
        /// Inode record of the root directory.
        root_inode: InodeRecord,
        /// First inode-id reservation limit (at least 2).
        limit: u64,
    },
    /// Inode-id reservation: ids below `limit` may have been handed out.
    Alloc {
        /// The new limit (at least 2; never below the current one, which the applier checks).
        limit: u64,
    },
    /// Create a regular file.
    Create(NewEntry),
    /// Create a directory.
    Mkdir(NewEntry),
    /// Create a symbolic link.
    Symlink(NewEntry),
    /// Add a hard link.
    Link(Link),
    /// Remove a name of a file or symlink.
    Unlink(Unlink),
    /// Remove a directory.
    Rmdir(Removal),
    /// Rename.
    Rename(Rename),
    /// Change attributes.
    Setattr(Setattr),
    /// Write data.
    Write(Write),
    /// Commit verified remote pack metadata and advance drained LSN cursor `W` (`WP-2.2a`).
    RemoteCommit(RemoteCommit),
    /// Atomically add compacted remote packs and remove swept/superseded pack ids (`WP-2.2b`).
    RemoteGc(RemoteGc),
    /// Create a special file (`FIFO`, `Socket`, `CharDevice`, `BlockDevice`, `WP-2.4a`).
    Mknod(NewEntry),
    /// Set an extended attribute (`WP-2.4a`, `PC-50`).
    SetXattr(SetXattr),
    /// Remove an extended attribute (`WP-2.4a`, `PC-50`).
    RemoveXattr(RemoveXattr),
    /// Punch a sparse hole in a regular file (`WP-2.4a`, `PC-63`).
    PunchHole(PunchHole),
    /// Unlink the final name of an open regular file (`WP-2.4a`, `PC-7`).
    OrphanUnlink(OrphanUnlink),
    /// Reclaim an orphan inode after last close or crash recovery (`WP-2.4a`, `PC-7`).
    ReclaimOrphan {
        /// Orphan inode id to delete along with its data and xattrs.
        id: InodeId,
    },
    /// Switch dataset semantic profile (`WP-2.4b`, `PC-14`, `PC-88`).
    SetProfile {
        /// Target semantic profile (`Posix`, `Windows`, `Mixed`).
        profile: SemanticProfile,
        /// Pinned Unicode version (`UNICODE_CASEFOLD_VERSION`).
        unicode_version: u16,
        /// Post-image format record with updated `INCOMPAT_CASEFOLD_INDEX`.
        format: FormatRecord,
    },
    /// Replacing rename in a casefold profile where the replaced entry's exact stored spelling
    /// differs from `rename.dst_name` (`WP-2.4b`, `PC-11..PC-13`).
    CasefoldRename {
        /// Standard rename payload (`replaced` is always `Some`).
        rename: Rename,
        /// Exact stored spelling of the replaced entry in `rename.dst_dir`.
        replaced_name: Vec<u8>,
    },
    /// Set or replace an ACL (`WP-2.4c`, `PC-40`).
    SetAcl(SetAcl),
    /// Remove an ACL (`WP-2.4c`, `PC-40`).
    DeleteAcl(DeleteAcl),
    /// Change attributes and rewrite the existing ACL in step (`WP-2.4c`, `PC-40`).
    SetattrAcl(SetattrAcl),
    /// Create an inode with an inherited ACL (`WP-2.4c`, `PC-43`).
    CreateWithAcl(CreateWithAcl),
    /// Take a snapshot; `snapshot_id` is the LSN of this record (`WP-2.5c`, `ADR-0016`).
    SnapshotCreate(SnapshotRecord),
    /// Post-image of a snapshot record in state `Deleting` (`WP-2.5c`).
    SnapshotDelete(SnapshotRecord),
    /// Begin a restore; it is the last record until the restore is finished (`WP-2.5c`).
    SnapshotRestore {
        /// The snapshot the dataset goes back to.
        snapshot_id: u64,
        /// The restore epoch from now on: the previous one plus 1.
        new_restore_epoch: u32,
    },
    /// Store the Merkle root of a snapshot (`WP-2.5c`, I-01).
    SnapshotSeal(SnapshotSeal),
    /// Post-image of a snapshot record of a schedule with another `keep_until` (`WP-3-SNAPSHOTS`).
    SnapshotKeep(SnapshotRecord),
    /// Turn quota accounting on or off (`WP-2.5a`). `on` while it is on recounts the usage.
    SetQuotaAccounting {
        /// Whether usage is counted afterwards.
        on: bool,
        /// Post-image of key `F`; differs from the stored one only in `INCOMPAT_QUOTA`.
        format: FormatRecord,
    },
    /// Set (`Some`) or remove (`None`) the limits of a subject (`WP-2.5a`, `PC-66`).
    SetQuota {
        /// Whom the limits apply to; never uid 0 or gid 0.
        subject: QuotaSubject,
        /// The new limits (at least one is set).
        limits: Option<QuotaLimits>,
    },
    /// A record that changes quota counters (`WP-2.5a`). While accounting is on, a record that
    /// changes a counter is always logged in this form, and any other record never is.
    Charged {
        /// Counters after the record, in canonical form (see `encode_usage_rows`).
        rows: Vec<QuotaUsageRow>,
        /// The wrapped record; it touches inodes and is not itself wrapped.
        inner: Box<Record>,
    },
    /// Make a directory the root of a new erase domain (`WP-2.5d`).
    SetDomain(SetDomain),
    /// Request an erase (`WP-2.5d`).
    EraseRequest(EraseStep),
    /// Cancel a requested erase (`WP-2.5d`).
    EraseCancel(EraseStep),
    /// Seal an erase (`WP-2.5d`).
    Erase(EraseSeal),
    /// Record a later step of a sealed erase (`WP-2.5d`).
    EraseProgress(EraseStep),
}

/// SNAPSHOT_SEAL payload: the snapshot record with its root, and the subtree root per domain.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SnapshotSeal {
    /// Post-image of the snapshot record; `sealed` is always set.
    pub record: SnapshotRecord,
    /// Subtree roots in strictly ascending domain order.
    pub domains: Vec<(DomainId, SnapshotDomainRoot)>,
}

/// One blind write to the metadata engine (schema v2 keys, `WP-2.1b`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum EngineEffect {
    /// Put key `F`: schema stamp (26) + dataset id (16) + default domain id (16).
    PutFormat(Vec<u8>),
    /// Put key `G`: encoded [`ProfileRecord`] (`WP-2.4b`).
    PutProfile(Vec<u8>),
    /// Rebuild (`true`) or clear (`false`) the dataset casefold index `C` (`WP-2.4b`).
    RebuildCasefoldIndex(bool),
    /// Put key `T` + domain id: encoded [`DomainRecord`].
    PutDomain(DomainId, Vec<u8>),
    /// Put key `L ‖ 2` + domain id: the directory a domain was set on (`WP-2.5d`).
    PutDomainRoot(DomainId, DomainRoot),
    /// Put key `L ‖ 1` + erase id: a job of the erase ledger (`WP-2.5d`).
    PutEraseJob(Box<EraseJob>),
    /// Put key `N`: inode-id reservation limit.
    PutAllocLimit(u64),
    /// Put key `K`: data-synced LSN.
    PutCheckpoint(u64),
    /// Put key `W`: remote-drained LSN (`WP-2.2a`).
    PutDrained(u64),
    /// Put key `S` + snapshot id (`WP-2.5c`).
    PutSnapshot(SnapshotRecord),
    /// Put key `S`: dataset-wide snapshot state (`WP-2.5c`).
    PutSnapshotGlobal(SnapshotGlobal),
    /// Put key `S` + snapshot id + domain id: subtree root (`WP-2.5c`).
    PutSnapshotDomain(u64, DomainId, SnapshotDomainRoot),
    /// Put key `O` + pack id: verified [`RemotePackMeta`] (`WP-2.2a`).
    PutRemotePack(RemotePackMeta),
    /// Delete key `O` + pack id (`WP-2.2b`).
    DeleteRemotePack(u64),
    /// Put key `X` + ino + ns + name/hash (`WP-2.4a`, `PC-50`).
    PutXattr {
        /// Owning inode id.
        ino: InodeId,
        /// Owning erase domain id.
        domain_id: DomainId,
        /// Key epoch of the owning inode.
        key_epoch: KeyEpoch,
        /// Attribute namespace.
        ns: XattrNamespace,
        /// Canonical attribute name.
        name: Vec<u8>,
        /// Attribute value bytes.
        value: Vec<u8>,
    },
    /// Delete key `X` + ino + ns + name/hash (`WP-2.4a`, `PC-50`).
    DeleteXattr {
        /// Owning inode id.
        ino: InodeId,
        /// Owning erase domain id.
        domain_id: DomainId,
        /// Key epoch of the owning inode.
        key_epoch: KeyEpoch,
        /// Attribute namespace.
        ns: XattrNamespace,
        /// Canonical attribute name.
        name: Vec<u8>,
    },
    /// Delete all extended attributes belonging to `ino` (`WP-2.4a`).
    DeleteAllXattrs(InodeId),
    /// Put key `A ‖ ino`: the inode's ACL (`WP-2.4c`, `PC-40`).
    PutAcl(InodeId, Acl),
    /// Delete key `A ‖ ino`; every final removal of an inode has it (`WP-2.4c`).
    DeleteAcl(InodeId),
    /// Put the usage row of a subject under `Q` (`WP-2.5a`).
    PutQuotaUsage(QuotaSubject, QuotaUsage),
    /// Delete the usage row of a subject.
    DeleteQuotaUsage(QuotaSubject),
    /// Put the limits row of a subject under `Q`.
    PutQuotaLimits(QuotaSubject, QuotaLimits),
    /// Delete the limits row of a subject.
    DeleteQuotaLimits(QuotaSubject),
    /// Delete every usage row and, with `true`, recount them from the inodes (`WP-2.5a`).
    RebuildQuota(bool),
    /// Put orphan marker `Z ‖ ino` (`WP-2.4a`, `PC-7`).
    PutOrphan(InodeId),
    /// Delete orphan marker `Z ‖ ino` (`WP-2.4a`, `PC-7`).
    DeleteOrphan(InodeId),
    /// Put key `I` + id: an encoded inode record.
    PutInode(InodeId, Vec<u8>),
    /// Delete key `I` + id.
    DeleteInode(InodeId),
    /// Put key `D` + parent + name/hash and key `R` + parent + cookie.
    PutDirent {
        /// Parent directory.
        parent: InodeId,
        /// Owning erase domain of the parent directory.
        parent_domain: DomainId,
        /// Key epoch of the parent directory.
        parent_key_epoch: KeyEpoch,
        /// Entry name (plaintext in memory).
        name: Vec<u8>,
        /// Child inode.
        child: InodeId,
        /// Dirent type byte.
        file_type: u8,
        /// The entry's cookie.
        cookie: u64,
    },
    /// Delete key `D` + parent + name/hash and key `R` + parent + cookie.
    DeleteDirent {
        /// Parent directory.
        parent: InodeId,
        /// Owning erase domain of the parent directory.
        parent_domain: DomainId,
        /// Key epoch of the parent directory.
        parent_key_epoch: KeyEpoch,
        /// Entry name (plaintext in memory).
        name: Vec<u8>,
        /// The cookie of the removed entry.
        cookie: u64,
    },
    /// Delete key `R` + parent + cookie only (the `D` key is overwritten by the same record).
    DeleteCookie {
        /// Parent directory.
        parent: InodeId,
        /// The cookie of the replaced entry.
        cookie: u64,
    },
}

/// One idempotent operation on the native data plane (`WP-1.5.md` Â§3.3).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DataEffect {
    /// Create the file, or truncate it to 0.
    CreateEmpty(InodeId),
    /// Write bytes at an offset.
    WriteAt(InodeId, u64, Vec<u8>),
    /// Set the file size.
    Truncate(InodeId, u64),
    /// Remove the file; succeeds when it is absent.
    Remove(InodeId),
    /// Punch a sparse hole `[offset, offset + len)` (`WP-2.4a`, `PC-63`).
    PunchHole(InodeId, u64, u64),
}

/// The effects of one record, in application order.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Effects {
    /// Blind puts and deletes for the metadata engine.
    pub engine: Vec<EngineEffect>,
    /// Operations for the data plane.
    pub data: Vec<DataEffect>,
}

fn corrupt(msg: &'static str) -> Error {
    Error::new(ErrorKind::Corrupt, msg)
}

fn check(ok: bool, msg: &'static str) -> Result<()> {
    if ok { Ok(()) } else { Err(corrupt(msg)) }
}

fn check_name(name: &[u8]) -> Result<()> {
    check(
        !name.is_empty() && name.len() <= NAME_MAX,
        "VFS record name length is not 1..=255",
    )?;
    check(
        !name.iter().any(|&b| b == 0 || b == b'/'),
        "VFS record name holds NUL or '/'",
    )?;
    check(
        name != b"." && name != b"..",
        "VFS record name is '.' or '..'",
    )
}

/// The end of a write, or `None` when it passes [`MAX_FILE_SIZE`].
fn write_end(offset: u64, len: usize) -> Option<u64> {
    let end = offset.checked_add(u64::try_from(len).ok()?)?;
    (end <= MAX_FILE_SIZE).then_some(end)
}

struct Reader<'a> {
    buf: &'a [u8],
}

impl<'a> Reader<'a> {
    fn take(&mut self, n: usize) -> Result<&'a [u8]> {
        let (head, tail) = self
            .buf
            .split_at_checked(n)
            .ok_or_else(|| corrupt("VFS record payload is truncated"))?;
        self.buf = tail;
        Ok(head)
    }

    fn array<const N: usize>(&mut self) -> Result<[u8; N]> {
        <[u8; N]>::try_from(self.take(N)?).map_err(|_| corrupt("VFS record payload is truncated"))
    }

    fn u8(&mut self) -> Result<u8> {
        Ok(u8::from_be_bytes(self.array()?))
    }

    fn u16(&mut self) -> Result<u16> {
        Ok(u16::from_be_bytes(self.array()?))
    }

    fn u32(&mut self) -> Result<u32> {
        Ok(u32::from_be_bytes(self.array()?))
    }

    fn u64(&mut self) -> Result<u64> {
        Ok(u64::from_be_bytes(self.array()?))
    }

    fn id(&mut self) -> Result<InodeId> {
        InodeId::new(self.u64()?).ok_or_else(|| corrupt("VFS record holds inode id 0"))
    }

    fn name(&mut self) -> Result<Vec<u8>> {
        let len = usize::from(self.u8()?);
        Ok(self.take(len)?.to_vec())
    }

    fn flag(&mut self, what: &'static str) -> Result<bool> {
        match self.u8()? {
            0 => Ok(false),
            1 => Ok(true),
            _ => Err(corrupt(what)),
        }
    }

    fn inode(&mut self) -> Result<InodeRecord> {
        let len = usize::from(self.u16()?);
        InodeRecord::decode(self.take(len)?).map_err(|e| {
            if e.kind() == ErrorKind::UnsupportedFormat {
                // An unknown inode record version is a format question (INV-9), not damage.
                e
            } else {
                corrupt("VFS record holds an invalid inode image").with_source(e)
            }
        })
    }

    fn finish(self) -> Result<()> {
        check(self.buf.is_empty(), "VFS record payload has trailing bytes")
    }
}

/// AAD context key used when `NFMV`-wrapping a journal record metadata body.
/// Binds `kind`, `domain_id`, and `key_epoch` from the outer header, and the record's `lsn`.
fn meta_aad_key(kind: u16, domain_id: DomainId, key_epoch: KeyEpoch, lsn: Lsn) -> [u8; 30] {
    let mut k = [0u8; 30];
    k[0..2].copy_from_slice(&kind.to_be_bytes());
    k[2..18].copy_from_slice(&domain_id.to_bytes());
    k[18..22].copy_from_slice(&key_epoch.to_be_bytes());
    k[22..30].copy_from_slice(&lsn.get().to_be_bytes());
    k
}

/// The domain whose keys seal the names and data of `record`; the zero id if it holds none.
pub(crate) fn record_domain(record: &Record) -> DomainId {
    record_domain_and_epoch(record).0
}

/// What [`decode`] puts in place of a name whose key was erased. The effects and preconditions of
/// such a record do not use it, see [`DatasetCrypto::is_domain_erased`]. It only has to be a valid
/// name, and another one for every sealed name.
fn erased_name(sealed: &[u8]) -> Vec<u8> {
    let tag = sealed.iter().rev().take(16);
    let hex: String = tag.map(|b| format!("{b:02x}")).collect();
    format!("erased-{hex}").into_bytes()
}

fn record_domain_and_epoch(record: &Record) -> (DomainId, KeyEpoch) {
    match record {
        Record::Init { format, .. } => (format.default_domain, KeyEpoch::INITIAL),
        Record::SetProfile { format, .. } | Record::SetQuotaAccounting { format, .. } => {
            (format.default_domain, KeyEpoch::INITIAL)
        }
        Record::Charged { inner, .. } => record_domain_and_epoch(inner),
        Record::Alloc { .. }
        | Record::SetQuota { .. }
        | Record::RemoteCommit(_)
        | Record::RemoteGc(_)
        | Record::SnapshotCreate(_)
        | Record::SnapshotDelete(_)
        | Record::SnapshotRestore { .. }
        | Record::SnapshotSeal(_)
        | Record::SnapshotKeep(_)
        | Record::ReclaimOrphan { .. }
        | Record::SetDomain(_)
        | Record::EraseRequest(_)
        | Record::EraseCancel(_)
        | Record::EraseProgress(_) => (DomainId::ZERO, KeyEpoch::INITIAL),
        // The name of the root entry is sealed for the domain that holds the entry.
        Record::Erase(e) => e
            .entry
            .as_ref()
            .map_or((DomainId::ZERO, KeyEpoch::INITIAL), |r| {
                (r.parent_inode.domain_id, r.parent_inode.key_epoch)
            }),
        Record::Create(e) | Record::Mkdir(e) | Record::Symlink(e) | Record::Mknod(e) => {
            (e.parent_inode.domain_id, e.parent_inode.key_epoch)
        }
        Record::Link(e) => (e.parent_inode.domain_id, e.parent_inode.key_epoch),
        Record::Unlink(e) => (e.parent_inode.domain_id, e.parent_inode.key_epoch),
        Record::OrphanUnlink(e) => (e.parent_inode.domain_id, e.parent_inode.key_epoch),
        Record::Rmdir(e) => (e.parent_inode.domain_id, e.parent_inode.key_epoch),
        Record::Rename(e) => (e.src_dir_inode.domain_id, e.src_dir_inode.key_epoch),
        Record::CasefoldRename { rename: e, .. } => {
            (e.src_dir_inode.domain_id, e.src_dir_inode.key_epoch)
        }
        Record::Setattr(e) => (e.inode.domain_id, e.inode.key_epoch),
        Record::SetXattr(e) => (e.inode.domain_id, e.inode.key_epoch),
        Record::RemoveXattr(e) => (e.inode.domain_id, e.inode.key_epoch),
        Record::PunchHole(e) => (e.inode.domain_id, e.inode.key_epoch),
        Record::SetAcl(e) => (e.inode.domain_id, e.inode.key_epoch),
        Record::DeleteAcl(e) => (e.inode.domain_id, e.inode.key_epoch),
        Record::SetattrAcl(e) => (e.attrs.inode.domain_id, e.attrs.inode.key_epoch),
        Record::CreateWithAcl(e) => (
            e.entry.parent_inode.domain_id,
            e.entry.parent_inode.key_epoch,
        ),
        Record::Write(e) => (e.inode.domain_id, e.inode.key_epoch),
    }
}

fn seal_inode_for_wire(
    id: InodeId,
    inode: &InodeRecord,
    crypto: Option<&DatasetCrypto>,
) -> Result<InodeRecord> {
    let Some(c) = crypto else {
        return Ok(inode.clone());
    };
    if inode.file_type == FileType::Symlink && !inode.target_encrypted {
        let Some(target) = &inode.target else {
            return Err(corrupt("symlink inode missing target"));
        };
        let sub = c.domain_subkeys(inode.domain_id, inode.key_epoch)?;
        let sealed = c.with_rng(|rng| {
            seal_domain_symlink(
                &sub.data,
                c.dataset_id(),
                inode.domain_id,
                inode.key_epoch,
                id,
                target,
                rng,
            )
        })?;
        let mut out = inode.clone();
        out.target = Some(sealed);
        out.target_encrypted = true;
        Ok(out)
    } else {
        Ok(inode.clone())
    }
}

fn open_inode_from_wire(
    id: InodeId,
    inode: InodeRecord,
    crypto: Option<&DatasetCrypto>,
) -> Result<InodeRecord> {
    if !inode.target_encrypted {
        if crypto.is_some() && inode.file_type == FileType::Symlink {
            return Err(corrupt("unencrypted symlink target in encrypted record"));
        }
        return Ok(inode);
    }
    let Some(c) = crypto else {
        return Err(Error::new(
            ErrorKind::InvalidConfig,
            "encrypted symlink target requires dataset keys",
        ));
    };
    let Some(sealed) = &inode.target else {
        return Err(corrupt("encrypted symlink inode missing target"));
    };
    if c.is_domain_erased(inode.domain_id)? {
        return Ok(inode);
    }
    let sub = c.domain_subkeys(inode.domain_id, inode.key_epoch)?;
    let (_ep, pt) = open_domain_symlink(&sub.data, c.dataset_id(), inode.domain_id, id, sealed)?;
    let mut out = inode;
    out.target = Some(pt);
    out.target_encrypted = false;
    Ok(out)
}

fn put_name_wire(
    out: &mut Vec<u8>,
    parent: InodeId,
    domain: DomainId,
    epoch: KeyEpoch,
    name: &[u8],
    crypto: Option<&DatasetCrypto>,
) -> Result<()> {
    match crypto {
        None => put_name(out, name),
        Some(c) => {
            let sub = c.domain_subkeys(domain, epoch)?;
            let binding = NameBinding::Record { parent };
            let sealed = c.with_rng(|rng| {
                seal_domain_name(&sub, c.dataset_id(), domain, epoch, binding, name, rng)
            })?;
            let len =
                u16::try_from(sealed.len()).map_err(|_| corrupt("encrypted name too long"))?;
            out.extend_from_slice(&len.to_be_bytes());
            out.extend_from_slice(&sealed);
            Ok(())
        }
    }
}

fn read_name_wire(
    r: &mut Reader<'_>,
    parent: InodeId,
    domain: DomainId,
    crypto: Option<&DatasetCrypto>,
) -> Result<Vec<u8>> {
    match crypto {
        None => r.name(),
        Some(c) => {
            let len = usize::from(r.u16()?);
            let sealed = r.take(len)?;
            let ep = if sealed.len() >= 12 {
                KeyEpoch::from_be_bytes([sealed[8], sealed[9], sealed[10], sealed[11]])
            } else {
                return Err(corrupt("encrypted name blob truncated"));
            };
            if c.is_domain_erased(domain)? {
                return Ok(erased_name(sealed));
            }
            let sub = c.domain_subkeys(domain, ep)?;
            let binding = NameBinding::Record { parent };
            let (_ep, pt) = open_domain_name(&sub, c.dataset_id(), domain, binding, sealed)?;
            Ok(pt)
        }
    }
}

fn put_bytes_u32(out: &mut Vec<u8>, bytes: &[u8]) -> Result<()> {
    let len = u32::try_from(bytes.len()).map_err(|_| corrupt("blob length exceeds u32"))?;
    out.extend_from_slice(&len.to_be_bytes());
    out.extend_from_slice(bytes);
    Ok(())
}

fn read_bytes_u32<'a>(r: &mut Reader<'a>, limit: usize, what: &'static str) -> Result<&'a [u8]> {
    let len = usize::try_from(r.u32()?).map_err(|_| corrupt(what))?;
    check(len <= limit, what)?;
    r.take(len)
}

fn put_acl(out: &mut Vec<u8>, acl: &Acl) -> Result<()> {
    put_bytes_u32(out, &acl.encode()?)
}

fn read_acl(r: &mut Reader<'_>) -> Result<Acl> {
    Acl::decode(read_bytes_u32(
        r,
        MAX_ACL_BYTES,
        "ACL in a VFS record is too long",
    )?)
}

fn put_snapshot(out: &mut Vec<u8>, record: &SnapshotRecord) -> Result<()> {
    put_bytes_u32(out, &record.encode()?)
}

fn read_snapshot(r: &mut Reader<'_>) -> Result<SnapshotRecord> {
    SnapshotRecord::decode(read_bytes_u32(
        r,
        SNAPSHOT_RECORD_LEN + MAX_SNAPSHOT_NAME,
        "snapshot record in a VFS record is too long",
    )?)
}

fn decode_snapshot_seal(r: &mut Reader<'_>) -> Result<SnapshotSeal> {
    let record = read_snapshot(r)?;
    let count = usize::try_from(r.u32()?).map_err(|_| corrupt("SNAPSHOT_SEAL domain count"))?;
    check(
        count <= MAX_SNAPSHOT_DOMAINS,
        "SNAPSHOT_SEAL has too many domains",
    )?;
    let mut domains = Vec::new();
    for _ in 0..count {
        let domain = DomainId::from_bytes(r.array::<16>()?);
        domains.push((
            domain,
            SnapshotDomainRoot::decode(r.take(SNAPSHOT_DOMAIN_LEN)?)?,
        ));
    }
    Ok(SnapshotSeal { record, domains })
}

/// Decodes the payload of the VFS record at `lsn` (payload version 3, or 4 when encrypted).
///
/// # Errors
///
/// [`ErrorKind::UnsupportedFormat`] for an unknown kind inside `0x0100..=0x01FF`, payload
/// version other than the one of the record's encryption mode, or unsupported INIT schema stamp.
/// [`ErrorKind::InvalidConfig`] when an encrypted payload is decoded without keys.
/// [`ErrorKind::Corrupt`] for structural errors, downgrade attempts, or AEAD failures,
/// which include an encrypted record that was sealed for another LSN.
pub fn decode(
    kind: u16,
    payload: &[u8],
    lsn: Lsn,
    crypto: Option<&DatasetCrypto>,
) -> Result<Record> {
    if !(KIND_RANGE_START..=KIND_RANGE_END).contains(&kind) {
        return Err(corrupt("record kind is not a VFS kind"));
    }
    if !(KIND_INIT..=KIND_LINK).contains(&kind)
        && !(KIND_MKNOD..=KIND_RECLAIM_ORPHAN).contains(&kind)
        && !(KIND_SET_ACL..=KIND_CREATE_WITH_ACL).contains(&kind)
        && !(KIND_SNAPSHOT_CREATE..=KIND_SNAPSHOT_SEAL).contains(&kind)
        && !(KIND_SET_QUOTA_ACCOUNTING..=KIND_CHARGED).contains(&kind)
        && !(KIND_SET_DOMAIN..=KIND_ERASE_PROGRESS).contains(&kind)
        && kind != KIND_SNAPSHOT_KEEP
        && kind != KIND_SET_PROFILE
        && kind != KIND_CASEFOLD_RENAME
        && kind != KIND_REMOTE_COMMIT
        && kind != KIND_REMOTE_GC
    {
        return Err(Error::new(
            ErrorKind::UnsupportedFormat,
            "unknown VFS record kind",
        ));
    }
    let mut outer = Reader { buf: payload };
    let version = outer.u8()?;
    let encrypted_format = outer.buf.first().is_some_and(|f| f & FLAG_ENCRYPTED != 0);
    let expected = if encrypted_format {
        PAYLOAD_VERSION_ENCRYPTED
    } else {
        PAYLOAD_VERSION
    };
    if version != expected {
        let msg = if version < expected {
            "VFS record payload version is no longer supported; copy data out and recreate the dataset"
        } else {
            "unsupported VFS record payload version"
        };
        return Err(Error::new(ErrorKind::UnsupportedFormat, msg));
    }
    let flags = outer.u8()?;
    if flags & !FLAG_ENCRYPTED != 0 {
        return Err(Error::new(
            ErrorKind::UnsupportedFormat,
            "VFS record outer header has unknown flag bits",
        ));
    }
    let encrypted = flags & FLAG_ENCRYPTED != 0;
    let domain_id = DomainId::from_bytes(outer.array::<16>()?);
    let key_epoch = KeyEpoch::from_be_bytes(outer.array::<4>()?);

    match (encrypted, crypto) {
        (true, None) => {
            return Err(Error::new(
                ErrorKind::InvalidConfig,
                "encrypted VFS journal record requires dataset keys",
            ));
        }
        (false, Some(_)) => {
            return Err(corrupt(
                "unencrypted VFS journal record in encrypted dataset (downgrade refused)",
            ));
        }
        _ => {}
    }
    check(
        encrypted || !(KIND_SET_DOMAIN..=KIND_ERASE_PROGRESS).contains(&kind),
        "erase domain record in an unencrypted dataset",
    )?;

    let record = if kind == KIND_WRITE {
        Record::Write(decode_write_outer(
            outer.buf, domain_id, key_epoch, lsn, crypto,
        )?)
    } else if kind == KIND_CHARGED {
        decode_charged(outer.buf, domain_id, key_epoch, lsn, crypto)?
    } else {
        let body_bytes = if let Some(c) = crypto {
            let aad_key = meta_aad_key(kind, domain_id, key_epoch, lsn);
            open_meta_value(c.dataset_subkeys(), c.dataset_id(), &aad_key, outer.buf)?
        } else {
            outer.buf.to_vec()
        };
        let mut r = Reader { buf: &body_bytes };
        let rec = match kind {
            KIND_INIT => {
                let format = decode_format(&mut r)?;
                check(
                    format.is_encrypted() == encrypted,
                    "INIT FormatRecord encryption flag contradicts outer record header",
                )?;
                Record::Init {
                    format,
                    root_inode: r.inode()?,
                    limit: r.u64()?,
                }
            }
            KIND_ALLOC => Record::Alloc { limit: r.u64()? },
            KIND_CREATE => Record::Create(decode_new_entry(&mut r, domain_id, crypto)?),
            KIND_MKDIR => Record::Mkdir(decode_new_entry(&mut r, domain_id, crypto)?),
            KIND_SYMLINK => Record::Symlink(decode_new_entry(&mut r, domain_id, crypto)?),
            KIND_MKNOD => Record::Mknod(decode_new_entry(&mut r, domain_id, crypto)?),
            KIND_SETXATTR => {
                let id = r.id()?;
                let ns = XattrNamespace::from_u8(r.u8()?)?;
                let wire_len =
                    usize::try_from(r.u32()?).map_err(|_| corrupt("SETXATTR wire len overflow"))?;
                let wire = r.take(wire_len)?;
                let inode = open_inode_from_wire(id, r.inode()?, crypto)?;
                let xv = if let Some(c) = crypto
                    && c.is_domain_erased(inode.domain_id)?
                {
                    XattrValue {
                        name: canonical_xattr_name(ns, &erased_name(wire))?,
                        value: Vec::new(),
                    }
                } else if let Some(c) = crypto {
                    let sub = c.domain_subkeys(inode.domain_id, inode.key_epoch)?;
                    let (ep, plain) = open_domain_xattr(
                        &sub.data,
                        c.dataset_id(),
                        inode.domain_id,
                        id,
                        ns.as_u8(),
                        wire,
                    )?;
                    check(
                        ep == inode.key_epoch,
                        "SETXATTR envelope key epoch mismatch",
                    )?;
                    XattrValue::decode(&plain)?
                } else {
                    XattrValue::decode(wire)?
                };
                Record::SetXattr(SetXattr {
                    id,
                    ns,
                    name: xv.name,
                    value: xv.value,
                    inode,
                })
            }
            KIND_REMOVEXATTR => {
                let id = r.id()?;
                let ns = XattrNamespace::from_u8(r.u8()?)?;
                let wire_len = usize::try_from(r.u32()?)
                    .map_err(|_| corrupt("REMOVEXATTR wire len overflow"))?;
                let wire = r.take(wire_len)?;
                let inode = open_inode_from_wire(id, r.inode()?, crypto)?;
                let name = if let Some(c) = crypto
                    && c.is_domain_erased(inode.domain_id)?
                {
                    canonical_xattr_name(ns, &erased_name(wire))?
                } else if let Some(c) = crypto {
                    let sub = c.domain_subkeys(inode.domain_id, inode.key_epoch)?;
                    let (ep, plain) = open_domain_xattr(
                        &sub.data,
                        c.dataset_id(),
                        inode.domain_id,
                        id,
                        ns.as_u8(),
                        wire,
                    )?;
                    check(
                        ep == inode.key_epoch,
                        "REMOVEXATTR envelope key epoch mismatch",
                    )?;
                    plain
                } else {
                    wire.to_vec()
                };
                Record::RemoveXattr(RemoveXattr {
                    id,
                    ns,
                    name,
                    inode,
                })
            }
            KIND_PUNCH_HOLE => Record::PunchHole(PunchHole {
                id: r.id()?,
                offset: r.u64()?,
                len: r.u64()?,
                inode: r.inode()?,
            }),
            KIND_ORPHAN_UNLINK => {
                let parent = r.id()?;
                let name = read_name_wire(&mut r, parent, domain_id, crypto)?;
                let victim = r.id()?;
                let cookie = r.u64()?;
                let parent_inode = r.inode()?;
                let victim_inode = r.inode()?;
                Record::OrphanUnlink(OrphanUnlink {
                    parent,
                    name,
                    victim,
                    cookie,
                    parent_inode,
                    victim_inode,
                })
            }
            KIND_RECLAIM_ORPHAN => Record::ReclaimOrphan { id: r.id()? },
            KIND_SNAPSHOT_CREATE => Record::SnapshotCreate(read_snapshot(&mut r)?),
            KIND_SNAPSHOT_DELETE => Record::SnapshotDelete(read_snapshot(&mut r)?),
            KIND_SNAPSHOT_RESTORE => Record::SnapshotRestore {
                snapshot_id: r.u64()?,
                new_restore_epoch: r.u32()?,
            },
            KIND_SNAPSHOT_SEAL => Record::SnapshotSeal(decode_snapshot_seal(&mut r)?),
            KIND_SNAPSHOT_KEEP => Record::SnapshotKeep(read_snapshot(&mut r)?),
            KIND_SET_PROFILE => {
                let profile = SemanticProfile::from_u8(r.u8()?)?;
                let unicode_version = r.u16()?;
                let format = decode_format(&mut r)?;
                check(
                    format.is_encrypted() == encrypted,
                    "SET_PROFILE FormatRecord encryption flag contradicts outer header",
                )?;
                Record::SetProfile {
                    profile,
                    unicode_version,
                    format,
                }
            }
            KIND_CASEFOLD_RENAME => {
                let rename = decode_rename(&mut r, domain_id, crypto)?;
                let dst_dom = rename
                    .dst_dir_inode
                    .as_ref()
                    .map_or(rename.src_dir_inode.domain_id, |i| i.domain_id);
                let mut replaced_name = read_name_wire(&mut r, rename.dst_dir, dst_dom, crypto)?;
                if let Some(c) = crypto
                    && c.is_domain_erased(dst_dom)?
                {
                    // Two spellings of one name.
                    replaced_name = rename.dst_name.to_ascii_uppercase();
                }
                Record::CasefoldRename {
                    rename,
                    replaced_name,
                }
            }
            KIND_SET_ACL => {
                let id = r.id()?;
                Record::SetAcl(SetAcl {
                    id,
                    inode: open_inode_from_wire(id, r.inode()?, crypto)?,
                    acl: read_acl(&mut r)?,
                })
            }
            KIND_DELETE_ACL => {
                let id = r.id()?;
                Record::DeleteAcl(DeleteAcl {
                    id,
                    inode: open_inode_from_wire(id, r.inode()?, crypto)?,
                })
            }
            KIND_SETATTR_ACL => Record::SetattrAcl(SetattrAcl {
                attrs: decode_setattr(&mut r, crypto)?,
                acl: read_acl(&mut r)?,
            }),
            KIND_CREATE_WITH_ACL => Record::CreateWithAcl(CreateWithAcl {
                kind: CreateAclKind::from_u8(r.u8()?)?,
                entry: decode_new_entry(&mut r, domain_id, crypto)?,
                acl: read_acl(&mut r)?,
            }),
            KIND_SET_QUOTA_ACCOUNTING => {
                let on = r.flag("SET_QUOTA_ACCOUNTING on is not 0 or 1")?;
                let format = decode_format(&mut r)?;
                check(
                    format.is_encrypted() == encrypted,
                    "SET_QUOTA_ACCOUNTING FormatRecord encryption flag contradicts outer header",
                )?;
                Record::SetQuotaAccounting { on, format }
            }
            KIND_SET_QUOTA => {
                let subject = QuotaSubject::decode_limits_row_id(r.array::<9>()?)?;
                let limits = if r.flag("SET_QUOTA presence is not 0 or 1")? {
                    Some(QuotaLimits::decode(r.take(QUOTA_LIMITS_LEN)?)?)
                } else {
                    None
                };
                Record::SetQuota { subject, limits }
            }
            KIND_SET_DOMAIN => Record::SetDomain(SetDomain {
                dir: r.id()?,
                inode: r.inode()?,
                row: DomainRecord::decode(r.take(DOMAIN_RECORD_LEN)?)?,
            }),
            KIND_ERASE_REQUEST => Record::EraseRequest(decode_erase_step(&mut r)?),
            KIND_ERASE_CANCEL => Record::EraseCancel(decode_erase_step(&mut r)?),
            KIND_ERASE => {
                let step = decode_erase_step(&mut r)?;
                let entry = r
                    .flag("ERASE entry flag is not 0 or 1")?
                    .then(|| decode_removal(&mut r, domain_id, crypto))
                    .transpose()?;
                Record::Erase(EraseSeal { step, entry })
            }
            KIND_ERASE_PROGRESS => Record::EraseProgress(decode_erase_step(&mut r)?),
            KIND_LINK => Record::Link(decode_link(&mut r, domain_id, crypto)?),
            KIND_UNLINK => Record::Unlink(decode_unlink(&mut r, domain_id, crypto)?),
            KIND_RMDIR => Record::Rmdir(decode_removal(&mut r, domain_id, crypto)?),
            KIND_RENAME => Record::Rename(decode_rename(&mut r, domain_id, crypto)?),
            KIND_REMOTE_COMMIT => {
                let drained_lsn = Lsn::new(r.u64()?);
                let count = usize::try_from(r.u32()?)
                    .map_err(|_| corrupt("REMOTE_COMMIT pack count overflows usize"))?;
                if count > MAX_REMOTE_COMMIT_PACKS {
                    return Err(corrupt("REMOTE_COMMIT pack count exceeds maximum"));
                }
                let mut packs = Vec::with_capacity(count.min(r.buf.len() / 4));
                for _ in 0..count {
                    let len = usize::try_from(r.u32()?)
                        .map_err(|_| corrupt("REMOTE_COMMIT pack entry len overflows usize"))?;
                    let raw = r.take(len)?;
                    packs.push(RemotePackMeta::decode(raw)?);
                }
                Record::RemoteCommit(RemoteCommit { drained_lsn, packs })
            }
            KIND_REMOTE_GC => {
                let added_count = usize::try_from(r.u32()?)
                    .map_err(|_| corrupt("REMOTE_GC added count overflows usize"))?;
                if added_count > MAX_REMOTE_COMMIT_PACKS {
                    return Err(corrupt("REMOTE_GC added count exceeds maximum"));
                }
                let mut added_packs = Vec::with_capacity(added_count.min(r.buf.len() / 4));
                for _ in 0..added_count {
                    let len = usize::try_from(r.u32()?)
                        .map_err(|_| corrupt("REMOTE_GC added entry len overflows usize"))?;
                    let raw = r.take(len)?;
                    added_packs.push(RemotePackMeta::decode(raw)?);
                }
                let removed_count = usize::try_from(r.u32()?)
                    .map_err(|_| corrupt("REMOTE_GC removed count overflows usize"))?;
                if removed_count > MAX_REMOTE_GC_REMOVED {
                    return Err(corrupt("REMOTE_GC removed count exceeds maximum"));
                }
                let mut removed_pack_ids = Vec::with_capacity(removed_count.min(r.buf.len() / 8));
                for _ in 0..removed_count {
                    removed_pack_ids.push(r.u64()?);
                }
                Record::RemoteGc(RemoteGc {
                    added_packs,
                    removed_pack_ids,
                })
            }
            _ => Record::Setattr(decode_setattr(&mut r, crypto)?),
        };
        r.finish()?;
        rec
    };
    validate(&record)?;
    check(
        record_domain_and_epoch(&record) == (domain_id, key_epoch),
        "VFS record outer header domain/epoch contradicts record body",
    )?;
    Ok(record)
}

/// Whether a record of `kind` may be wrapped in [`Record::Charged`]: it touches inodes.
const fn is_chargeable_kind(kind: u16) -> bool {
    matches!(
        kind,
        KIND_CREATE..=KIND_LINK
            | KIND_MKNOD..=KIND_RECLAIM_ORPHAN
            | KIND_CASEFOLD_RENAME
            | KIND_SET_ACL..=KIND_CREATE_WITH_ACL
    )
}

/// The part of a CHARGED payload after its outer header.
fn decode_charged(
    buf: &[u8],
    domain_id: DomainId,
    key_epoch: KeyEpoch,
    lsn: Lsn,
    crypto: Option<&DatasetCrypto>,
) -> Result<Record> {
    let mut r = Reader { buf };
    let inner_kind = r.u16()?;
    // Before the recursive decode, so a wrapper cannot hold another one.
    check(
        is_chargeable_kind(inner_kind),
        "CHARGED wraps a record that cannot change a quota counter",
    )?;
    let sealed = read_bytes_u32(&mut r, MAX_CHARGED_ROWS_WIRE, "CHARGED rows are too long")?;
    let rows = match crypto {
        Some(c) => decode_usage_rows(&open_meta_value(
            c.dataset_subkeys(),
            c.dataset_id(),
            &meta_aad_key(KIND_CHARGED, domain_id, key_epoch, lsn),
            sealed,
        )?)?,
        None => decode_usage_rows(sealed)?,
    };
    Ok(Record::Charged {
        rows,
        inner: Box::new(decode(inner_kind, r.buf, lsn, crypto)?),
    })
}

/// A format record in journal payloads: the fields of key `F`, the dataset id first.
fn put_format(body: &mut Vec<u8>, format: &FormatRecord) {
    body.extend_from_slice(&format.dataset.to_bytes());
    body.extend_from_slice(&format.stamp.encode());
    body.extend_from_slice(&format.default_domain.to_bytes());
}

/// Reads what [`put_format`] writes: dataset id (16), schema stamp (26), default domain id (16).
fn decode_format(r: &mut Reader<'_>) -> Result<FormatRecord> {
    let dataset = r.array::<16>()?;
    let stamp = r.array::<26>()?;
    let default_domain = r.array::<16>()?;
    let mut full = Vec::with_capacity(FORMAT_RECORD_LEN);
    full.extend_from_slice(&stamp);
    full.extend_from_slice(&dataset);
    full.extend_from_slice(&default_domain);
    FormatRecord::decode(&full)
}

/// Longest encoded [`EraseJob`]: every domain, both holder texts, and room for the fixed fields.
const MAX_ERASE_JOB_BYTES: usize = 4096 + MAX_ERASE_DOMAINS * 16;

fn decode_erase_step(r: &mut Reader<'_>) -> Result<EraseStep> {
    let job = EraseJob::decode(read_bytes_u32(
        r,
        MAX_ERASE_JOB_BYTES,
        "erase job in a VFS record is too long",
    )?)?;
    let rows = job
        .covered_domains()
        .iter()
        .map(|_| DomainRecord::decode(r.take(DOMAIN_RECORD_LEN)?))
        .collect::<Result<_>>()?;
    Ok(EraseStep { job, rows })
}

fn encode_erase_step(out: &mut Vec<u8>, e: &EraseStep) -> Result<()> {
    put_bytes_u32(out, &e.job.encode()?)?;
    for row in &e.rows {
        out.extend_from_slice(&row.encode());
    }
    Ok(())
}

fn decode_new_entry(
    r: &mut Reader<'_>,
    domain_id: DomainId,
    crypto: Option<&DatasetCrypto>,
) -> Result<NewEntry> {
    let parent = r.id()?;
    let name = read_name_wire(r, parent, domain_id, crypto)?;
    let child = r.id()?;
    let raw_child = r.inode()?;
    let child_inode = open_inode_from_wire(child, raw_child, crypto)?;
    let parent_inode = r.inode()?;
    let cookie = r.u64()?;
    Ok(NewEntry {
        parent,
        name,
        child,
        child_inode,
        parent_inode,
        cookie,
    })
}

fn decode_link(
    r: &mut Reader<'_>,
    domain_id: DomainId,
    crypto: Option<&DatasetCrypto>,
) -> Result<Link> {
    let parent = r.id()?;
    let name = read_name_wire(r, parent, domain_id, crypto)?;
    let target = r.id()?;
    let raw_target = r.inode()?;
    let target_inode = open_inode_from_wire(target, raw_target, crypto)?;
    let parent_inode = r.inode()?;
    let cookie = r.u64()?;
    Ok(Link {
        parent,
        name,
        target,
        target_inode,
        parent_inode,
        cookie,
    })
}

fn decode_unlink(
    r: &mut Reader<'_>,
    domain_id: DomainId,
    crypto: Option<&DatasetCrypto>,
) -> Result<Unlink> {
    let parent = r.id()?;
    let name = read_name_wire(r, parent, domain_id, crypto)?;
    let victim = r.id()?;
    let victim_type = FileType::from_u8(r.u8()?)?;
    let cookie = r.u64()?;
    let survivor = if r.flag("UNLINK survivor flag is not 0 or 1")? {
        Some(open_inode_from_wire(victim, r.inode()?, crypto)?)
    } else {
        None
    };
    let parent_inode = r.inode()?;
    Ok(Unlink {
        parent,
        name,
        victim,
        victim_type,
        cookie,
        survivor,
        parent_inode,
    })
}

fn decode_removal(
    r: &mut Reader<'_>,
    domain_id: DomainId,
    crypto: Option<&DatasetCrypto>,
) -> Result<Removal> {
    let parent = r.id()?;
    let name = read_name_wire(r, parent, domain_id, crypto)?;
    let victim = r.id()?;
    let cookie = r.u64()?;
    let parent_inode = r.inode()?;
    Ok(Removal {
        parent,
        name,
        victim,
        cookie,
        parent_inode,
    })
}

fn decode_rename(
    r: &mut Reader<'_>,
    domain_id: DomainId,
    crypto: Option<&DatasetCrypto>,
) -> Result<Rename> {
    let src_dir = r.id()?;
    let src_name = read_name_wire(r, src_dir, domain_id, crypto)?;
    let src_cookie = r.u64()?;
    let src_dir_inode = r.inode()?;
    let dst_dir_inode = if r.flag("RENAME same-directory flag is not 0 or 1")? {
        None
    } else {
        Some(r.inode()?)
    };
    let dst_dom = dst_dir_inode
        .as_ref()
        .map_or(src_dir_inode.domain_id, |i| i.domain_id);
    let dst_dir = r.id()?;
    let dst_name = read_name_wire(r, dst_dir, dst_dom, crypto)?;
    let dst_cookie = r.u64()?;
    let moved = r.id()?;
    let raw_moved = r.inode()?;
    let moved_inode = open_inode_from_wire(moved, raw_moved, crypto)?;
    let replaced = if r.flag("RENAME replaced flag is not 0 or 1")? {
        let id = r.id()?;
        let cookie = r.u64()?;
        let file_type = FileType::from_u8(r.u8()?)?;
        let survivor = if r.flag("RENAME survivor flag is not 0 or 1")? {
            Some(open_inode_from_wire(id, r.inode()?, crypto)?)
        } else {
            None
        };
        Some(Replaced {
            id,
            cookie,
            file_type,
            survivor,
        })
    } else {
        None
    };
    let entry_type = FileType::from_u8(r.u8()?)?;
    Ok(Rename {
        src_dir,
        src_name,
        src_cookie,
        dst_dir,
        dst_name,
        dst_cookie,
        moved,
        moved_inode,
        src_dir_inode,
        dst_dir_inode,
        replaced,
        entry_type,
    })
}

fn decode_setattr(r: &mut Reader<'_>, crypto: Option<&DatasetCrypto>) -> Result<Setattr> {
    let id = r.id()?;
    let inode = open_inode_from_wire(id, r.inode()?, crypto)?;
    let flags = r.u8()?;
    check(
        flags & !SETATTR_SIZE_BIT == 0,
        "SETATTR reserved flag bit is set",
    )?;
    Ok(Setattr {
        id,
        inode,
        size_changed: flags & SETATTR_SIZE_BIT != 0,
    })
}

fn decode_write_outer(
    buf: &[u8],
    domain_id: DomainId,
    key_epoch: KeyEpoch,
    lsn: Lsn,
    crypto: Option<&DatasetCrypto>,
) -> Result<Write> {
    const MAX_WRITE_ENVELOPE: usize = MAX_WRITE_DATA + 256;
    let mut outer = Reader { buf };
    let (id, offset, inode, address, env_bytes) = if let Some(c) = crypto {
        let sealed_meta = read_bytes_u32(&mut outer, 64 * 1024, "WRITE metadata blob too large")?;
        let aad_key = meta_aad_key(KIND_WRITE, domain_id, key_epoch, lsn);
        let plain_meta =
            open_meta_value(c.dataset_subkeys(), c.dataset_id(), &aad_key, sealed_meta)?;
        let mut mr = Reader { buf: &plain_meta };
        let id = mr.id()?;
        let offset = mr.u64()?;
        let inode = mr.inode()?;
        let address = ChunkAddress::from_bytes(mr.array()?);
        mr.finish()?;
        let env = read_bytes_u32(&mut outer, MAX_WRITE_ENVELOPE, "WRITE envelope too large")?;
        outer.finish()?;
        (id, offset, inode, Some(address), env)
    } else {
        let id = outer.id()?;
        let offset = outer.u64()?;
        let inode = outer.inode()?;
        let env = read_bytes_u32(&mut outer, MAX_WRITE_ENVELOPE, "WRITE envelope too large")?;
        outer.finish()?;
        (id, offset, inode, None, env)
    };
    if let Some(c) = crypto
        && c.is_domain_erased(inode.domain_id)?
    {
        return Ok(Write {
            id,
            offset,
            inode,
            data: Vec::new(),
        });
    }
    let opened = if let Some(c) = crypto {
        let sub = c.domain_subkeys(inode.domain_id, inode.key_epoch)?;
        let o = open_chunk(
            env_bytes,
            c.dataset_id(),
            inode.domain_id,
            address,
            None,
            Some(&sub),
        )?;
        if o.header.aead_alg != AeadAlg::Aes256GcmHkdfSha256 {
            return Err(corrupt(
                "unencrypted NFCE envelope in encrypted WRITE record",
            ));
        }
        if o.header.dataset_id != c.dataset_id()
            || o.header.domain_id != inode.domain_id
            || o.header.key_epoch != inode.key_epoch
        {
            return Err(corrupt("NFCE envelope context mismatch in WRITE record"));
        }
        o
    } else {
        let o = open_chunk(
            env_bytes,
            DatasetId::from_bytes([0u8; 16]),
            inode.domain_id,
            None,
            None,
            None,
        )?;
        if o.header.aead_alg != AeadAlg::None {
            return Err(corrupt(
                "encrypted NFCE envelope in unencrypted WRITE record",
            ));
        }
        if o.header.domain_id != inode.domain_id || o.header.key_epoch != inode.key_epoch {
            return Err(corrupt(
                "NFCE envelope domain/epoch mismatch in WRITE record",
            ));
        }
        o
    };
    check(
        opened.plaintext.len() <= MAX_WRITE_DATA,
        "WRITE data exceeds MAX_WRITE_DATA",
    )?;
    Ok(Write {
        id,
        offset,
        inode,
        data: opened.plaintext,
    })
}

/// Every structural rule that needs no current state (R-1.5-21). Run by [`decode`] and by
/// [`encode`], so the two accept the same records.
fn validate(record: &Record) -> Result<()> {
    match record {
        Record::Init {
            format,
            root_inode,
            limit,
        } => {
            format.stamp.check(SCHEMA_FORMAT)?;
            let meta_enc = format.stamp.incompat & INCOMPAT_ENCRYPTED_META != 0;
            let names_enc = format.stamp.incompat & INCOMPAT_NAMES_ENCRYPTED != 0;
            if meta_enc != names_enc {
                return Err(corrupt(
                    "INIT stamp must set both INCOMPAT_ENCRYPTED_META and INCOMPAT_NAMES_ENCRYPTED together",
                ));
            }
            check(*limit >= 2, "INIT limit is below 2")?;
            check_image(root_inode)?;
            check(
                root_inode.file_type == FileType::Directory,
                "INIT root image is not a directory",
            )
        }
        Record::Alloc { limit } => check(*limit >= 2, "ALLOC limit is below 2"),
        Record::RemoteCommit(rc) => {
            check(
                rc.packs.len() <= MAX_REMOTE_COMMIT_PACKS,
                "REMOTE_COMMIT pack count exceeds maximum",
            )?;
            for p in &rc.packs {
                let _ = p.encode()?;
            }
            Ok(())
        }
        Record::RemoteGc(gc) => {
            check(
                gc.added_packs.len() <= MAX_REMOTE_COMMIT_PACKS,
                "REMOTE_GC added pack count exceeds maximum",
            )?;
            check(
                gc.removed_pack_ids.len() <= MAX_REMOTE_GC_REMOVED,
                "REMOTE_GC removed pack count exceeds maximum",
            )?;
            check(
                !gc.added_packs.is_empty() || !gc.removed_pack_ids.is_empty(),
                "REMOTE_GC record must add or remove at least one pack",
            )?;
            let mut prev: Option<u64> = None;
            for &pid in &gc.removed_pack_ids {
                if let Some(p) = prev {
                    check(
                        pid > p,
                        "REMOTE_GC removed_pack_ids must be strictly sorted ascending",
                    )?;
                }
                prev = Some(pid);
            }
            let mut added_ids = std::collections::BTreeSet::new();
            for p in &gc.added_packs {
                let _ = p.encode()?;
                check(
                    added_ids.insert(p.pack_id),
                    "REMOTE_GC duplicate pack_id in added_packs",
                )?;
                check(
                    gc.removed_pack_ids.binary_search(&p.pack_id).is_err(),
                    "REMOTE_GC pack_id appears in both added_packs and removed_pack_ids",
                )?;
            }
            Ok(())
        }
        Record::Create(e) => validate_new_entry(e, FileType::Regular),
        Record::Mkdir(e) => validate_new_entry(e, FileType::Directory),
        Record::Symlink(e) => validate_new_entry(e, FileType::Symlink),
        Record::Mknod(e) => {
            check(
                CreateAclKind::for_type(e.child_inode.file_type) == CreateAclKind::Mknod,
                "MKNOD child image is not a special file",
            )?;
            validate_new_entry(e, e.child_inode.file_type)
        }
        Record::SetAcl(e) => {
            check_image(&e.inode)?;
            check_acl(&e.acl, &e.inode)
        }
        Record::DeleteAcl(e) => check_image(&e.inode),
        Record::SetQuotaAccounting { on, format } => {
            format.stamp.check(SCHEMA_FORMAT)?;
            check(
                (format.stamp.incompat & INCOMPAT_ENCRYPTED_META != 0)
                    == (format.stamp.incompat & INCOMPAT_NAMES_ENCRYPTED != 0),
                "SET_QUOTA_ACCOUNTING stamp must set both encryption incompat bits together",
            )?;
            check(
                format.has_quota() == *on,
                "SET_QUOTA_ACCOUNTING format flag contradicts the switch",
            )
        }
        Record::SetQuota { subject, limits } => {
            check(
                !matches!(subject, QuotaSubject::User(0) | QuotaSubject::Group(0)),
                "SET_QUOTA limits uid 0 or gid 0",
            )?;
            check(
                limits.is_none_or(|l| !l.is_unlimited()),
                "SET_QUOTA carries limits that limit nothing",
            )
        }
        Record::Charged { rows, inner } => {
            encode_usage_rows(rows)
                .map_err(|_| corrupt("CHARGED usage rows are not in canonical form"))?;
            check(
                !matches!(
                    **inner,
                    Record::Init { .. }
                        | Record::Alloc { .. }
                        | Record::SetProfile { .. }
                        | Record::RemoteCommit(_)
                        | Record::RemoteGc(_)
                        | Record::SetQuotaAccounting { .. }
                        | Record::SetQuota { .. }
                        | Record::Charged { .. }
                ),
                "CHARGED wraps a record that cannot change a quota counter",
            )?;
            validate(inner)
        }
        Record::SetattrAcl(e) => {
            validate_setattr(&e.attrs)?;
            check_acl(&e.acl, &e.attrs.inode)
        }
        Record::CreateWithAcl(e) => {
            let t = e.entry.child_inode.file_type;
            check(
                CreateAclKind::for_type(t) == e.kind,
                "CREATE_WITH_ACL kind differs from the child image type",
            )?;
            validate_new_entry(&e.entry, t)?;
            check_acl(&e.acl, &e.entry.child_inode)
        }
        Record::SetXattr(e) => {
            check_image(&e.inode)?;
            let canon =
                canonical_xattr_name(e.ns, &e.name).map_err(|_| corrupt("invalid xattr name"))?;
            check(canon == e.name, "SETXATTR name is not canonical")?;
            check(
                e.name.len() <= MAX_XATTR_NAME_LEN && e.value.len() <= MAX_XATTR_VALUE_LEN,
                "SETXATTR exceeds T-O4 bounds",
            )
        }
        Record::RemoveXattr(e) => {
            check_image(&e.inode)?;
            let canon =
                canonical_xattr_name(e.ns, &e.name).map_err(|_| corrupt("invalid xattr name"))?;
            check(canon == e.name, "REMOVEXATTR name is not canonical")
        }
        Record::PunchHole(e) => {
            check_image(&e.inode)?;
            check(
                e.inode.file_type == FileType::Regular,
                "PUNCH_HOLE target is not a regular file",
            )?;
            check(e.len > 0, "PUNCH_HOLE len must be non-zero")?;
            check(
                e.offset
                    .checked_add(e.len)
                    .is_some_and(|end| end <= MAX_FILE_SIZE),
                "PUNCH_HOLE range exceeds MAX_FILE_SIZE",
            )
        }
        Record::OrphanUnlink(e) => {
            check_name(&e.name)?;
            check_dir_image(&e.parent_inode, "ORPHAN_UNLINK parent is not a directory")?;
            check_image(&e.victim_inode)?;
            check(
                e.victim_inode.file_type == FileType::Regular,
                "ORPHAN_UNLINK victim is not a regular file",
            )?;
            check(
                e.victim_inode.nlink == 0,
                "ORPHAN_UNLINK victim nlink must be 0",
            )?;
            check(
                e.victim != InodeId::ROOT && e.victim != e.parent,
                "ORPHAN_UNLINK victim is root or its own parent",
            )?;
            check(e.cookie >= MIN_COOKIE, "ORPHAN_UNLINK cookie below minimum")
        }
        Record::ReclaimOrphan { id } => {
            check(*id != InodeId::ROOT, "RECLAIM_ORPHAN cannot remove root")
        }
        Record::SnapshotCreate(s) => check(
            s.state == SnapshotState::Live && s.sealed.is_none(),
            "SNAPSHOT_CREATE of a deleted or sealed snapshot",
        ),
        Record::SnapshotDelete(s) => check(
            s.state == SnapshotState::Deleting && s.hold_mode == HoldMode::None,
            "SNAPSHOT_DELETE leaves the snapshot live or ignores a hold",
        ),
        Record::SnapshotRestore {
            snapshot_id,
            new_restore_epoch,
        } => check(
            *snapshot_id != 0 && (1..=MAX_RESTORE_EPOCH).contains(new_restore_epoch),
            "SNAPSHOT_RESTORE id or epoch out of range",
        ),
        Record::SnapshotSeal(e) => validate_snapshot_seal(e),
        Record::SnapshotKeep(s) => {
            check(
                s.state == SnapshotState::Live && s.origin == SnapshotOrigin::Schedule,
                "SNAPSHOT_KEEP of a deleted snapshot or of one that no schedule took",
            )?;
            check(
                s.keep_until.is_none() || s.is_kept(),
                "SNAPSHOT_KEEP with an end that nobody can choose",
            )
        }
        Record::SetProfile {
            profile,
            unicode_version,
            format,
        } => {
            format.stamp.check(SCHEMA_FORMAT)?;
            let meta_enc = format.stamp.incompat & INCOMPAT_ENCRYPTED_META != 0;
            let names_enc = format.stamp.incompat & INCOMPAT_NAMES_ENCRYPTED != 0;
            check(
                meta_enc == names_enc,
                "SET_PROFILE stamp must set both encryption incompat bits together",
            )?;
            if *unicode_version != UNICODE_CASEFOLD_VERSION {
                return Err(Error::new(
                    ErrorKind::UnsupportedFormat,
                    format!("unsupported Unicode casefold version {unicode_version}"),
                ));
            }
            check(
                format.has_casefold() == profile.uses_casefold(),
                "SET_PROFILE format casefold flag contradicts profile",
            )
        }
        Record::CasefoldRename {
            rename,
            replaced_name,
        } => {
            validate_rename(rename)?;
            check_name(replaced_name)?;
            check(
                rename.replaced.is_some(),
                "CASEFOLD_RENAME requires a replaced entry",
            )?;
            check(
                replaced_name != &rename.dst_name,
                "CASEFOLD_RENAME replaced_name equals dst_name",
            )?;
            let rf = fold_name_bytes(replaced_name)
                .map_err(|_| corrupt("CASEFOLD_RENAME replaced_name is not valid UTF-8"))?;
            let df = fold_name_bytes(&rename.dst_name)
                .map_err(|_| corrupt("CASEFOLD_RENAME dst_name is not valid UTF-8"))?;
            check(
                rf == df,
                "CASEFOLD_RENAME replaced_name and dst_name do not fold identically",
            )
        }
        Record::SetDomain(e) => validate_set_domain(e),
        Record::EraseRequest(e) => validate_erase_step(e, e.job.state == EraseState::Requested),
        Record::EraseCancel(e) => validate_erase_step(e, e.job.state == EraseState::Cancelled),
        Record::EraseProgress(e) => validate_erase_step(e, e.job.state >= EraseState::KeysDeleted),
        Record::Erase(e) => {
            validate_erase_step(&e.step, e.step.job.state == EraseState::Sealed)?;
            let Some(entry) = &e.entry else {
                return Ok(());
            };
            validate_rmdir(entry)?;
            check(
                e.step
                    .job
                    .domains
                    .binary_search(&entry.parent_inode.domain_id)
                    .is_err(),
                "ERASE removes an entry of a directory that it erases",
            )
        }
        Record::Link(e) => validate_link(e),
        Record::Unlink(e) => validate_unlink(e),
        Record::Rmdir(e) => validate_rmdir(e),
        Record::Rename(e) => validate_rename(e),
        Record::Setattr(e) => validate_setattr(e),
        Record::Write(e) => {
            check(
                e.data.len() <= MAX_WRITE_DATA,
                "WRITE data exceeds MAX_WRITE_DATA",
            )?;
            check_image(&e.inode)?;
            check(
                e.inode.file_type == FileType::Regular,
                "WRITE image is not a regular file",
            )?;
            check(
                e.inode.size <= MAX_FILE_SIZE,
                "WRITE image size exceeds the maximum file size",
            )?;
            let end = write_end(e.offset, e.data.len())
                .ok_or_else(|| corrupt("WRITE end exceeds the maximum file size"))?;
            check(
                e.inode.size >= end,
                "WRITE image size does not cover the written range",
            )
        }
    }
}

fn validate_snapshot_seal(e: &SnapshotSeal) -> Result<()> {
    check(
        e.record.state == SnapshotState::Live,
        "SNAPSHOT_SEAL of a deleted snapshot",
    )?;
    let root = e
        .record
        .sealed
        .ok_or_else(|| corrupt("SNAPSHOT_SEAL without a root"))?;
    check(
        e.domains.len() <= MAX_SNAPSHOT_DOMAINS
            && u32::try_from(e.domains.len()) == Ok(root.domain_count),
        "SNAPSHOT_SEAL domain count contradicts its root",
    )?;
    check(
        e.domains.windows(2).all(|p| match p {
            [(a, _), (b, _)] => a.to_bytes() < b.to_bytes(),
            _ => true,
        }),
        "SNAPSHOT_SEAL domains are not in ascending order",
    )?;
    let inodes = e
        .domains
        .iter()
        .try_fold(0u64, |n, (_, d)| n.checked_add(d.inode_count));
    check(
        inodes == Some(root.inode_count),
        "SNAPSHOT_SEAL inode counts contradict its root",
    )
}

fn validate_set_domain(e: &SetDomain) -> Result<()> {
    check_dir_image(&e.inode, "SET_DOMAIN image is not a directory")?;
    check(
        e.dir != InodeId::ROOT && e.inode.size == 0 && e.inode.nlink == 2,
        "SET_DOMAIN of the root or of a directory with entries",
    )?;
    check(
        e.row.kind == DomainKind::Directory
            && e.row.state == DomainState::Active
            && e.row.erase_lsn == Lsn::ZERO
            && e.row.key_epoch == e.inode.key_epoch,
        "SET_DOMAIN row is not that of a new directory domain",
    )?;
    check(
        e.inode.domain_id != DomainId::ZERO
            && e.row.parent_domain.is_some()
            && e.row.parent_domain != Some(e.inode.domain_id),
        "SET_DOMAIN has an invalid domain or parent domain",
    )
}

/// The state of the job is one that the record kind may carry, and the rows follow the job.
fn validate_erase_step(e: &EraseStep, kind_ok: bool) -> Result<()> {
    check(
        kind_ok,
        "erase record kind contradicts the state of its job",
    )?;
    check(
        e.rows.len() == e.job.covered_domains().len(),
        "erase record does not have one row for each domain",
    )?;
    let state = e.job.domain_state();
    check(
        e.rows
            .iter()
            .all(|r| r.state == state && r.erase_lsn == e.job.seal_lsn),
        "domain row in an erase record does not follow the job",
    )
}

fn validate_setattr(e: &Setattr) -> Result<()> {
    check_image(&e.inode)?;
    if e.size_changed {
        check(
            e.inode.file_type == FileType::Regular,
            "SETATTR changes the size of something that is not a file",
        )?;
        check(
            e.inode.size <= MAX_FILE_SIZE,
            "SETATTR size exceeds the maximum file size",
        )?;
    }
    Ok(())
}

/// An ACL fits the inode it is stored with, and the image's permission bits are its summary.
fn check_acl(acl: &Acl, inode: &InodeRecord) -> Result<()> {
    acl.validate_for(inode.file_type == FileType::Directory)
        .map_err(|_| corrupt("ACL in a VFS record is not valid for its inode"))?;
    check(
        inode.mode.get() & 0o777 == acl.to_mode(),
        "mode of an inode image differs from the summary of its ACL",
    )
}

/// Rules of one inode image that hold whatever record carries it: the symlink target is present
/// exactly for a symlink and within limits, a verifier sits on a regular file, and only a
/// directory has a parent link. [`InodeRecord::decode`] enforces the same, so an image that
/// passes here encodes to bytes that decode.
fn check_image(inode: &InodeRecord) -> Result<()> {
    match (&inode.target, inode.file_type) {
        // Only the image of a symlink in an erased domain is still sealed after decoding.
        (Some(_), FileType::Symlink) if inode.target_encrypted => {}
        (Some(t), FileType::Symlink) => {
            check(
                !t.is_empty() && t.len() <= MAX_SYMLINK_TARGET,
                "symlink image target length is not 1..=4096",
            )?;
            check(!t.contains(&0), "symlink image target holds NUL")?;
            check(
                u64::try_from(t.len()).ok() == Some(inode.size),
                "symlink image size differs from its target length",
            )?;
        }
        (None, FileType::Symlink)
        | (
            Some(_),
            FileType::Regular
            | FileType::Directory
            | FileType::Fifo
            | FileType::Socket
            | FileType::CharDevice
            | FileType::BlockDevice,
        ) => {
            return Err(corrupt("inode image target does not match its type"));
        }
        (
            None,
            FileType::Regular
            | FileType::Directory
            | FileType::Fifo
            | FileType::Socket
            | FileType::CharDevice
            | FileType::BlockDevice,
        ) => {}
    }
    check(
        matches!(
            inode.file_type,
            FileType::CharDevice | FileType::BlockDevice
        ) == inode.rdev.is_some(),
        "rdev presence does not match device-node file type",
    )?;
    check(
        inode.create_verifier.is_none() || inode.file_type == FileType::Regular,
        "create verifier on an image that is not a file",
    )?;
    check(
        inode.file_type == FileType::Directory || inode.parent.is_none(),
        "image of a non-directory holds a parent link",
    )
}

/// The cookie of an entry added to the directory whose post-image is `dir` (R-MB3-4).
fn check_added_cookie(cookie: u64, dir: &InodeRecord) -> Result<()> {
    check(
        cookie >= MIN_COOKIE && dir.change.checked_add(1) == Some(cookie),
        "entry cookie is not the directory change plus one",
    )
}

fn check_dir_image(inode: &InodeRecord, msg: &'static str) -> Result<()> {
    check_image(inode)?;
    check(inode.file_type == FileType::Directory, msg)
}

fn validate_new_entry(e: &NewEntry, child_type: FileType) -> Result<()> {
    check_name(&e.name)?;
    check_image(&e.child_inode)?;
    check_dir_image(&e.parent_inode, "parent image is not a directory")?;
    check(
        e.child != e.parent && e.child != InodeId::ROOT,
        "new inode is its own parent or the root",
    )?;
    check(
        e.child_inode.file_type == child_type,
        "new inode image has the wrong type",
    )?;
    match child_type {
        FileType::Regular => {
            check(
                e.child_inode.size == 0,
                "new file image has a non-zero size",
            )?;
            check(e.child_inode.nlink == 1, "new file image nlink is not 1")?;
        }
        FileType::Directory => {
            check(
                e.child_inode.size == 0,
                "new directory image has a non-zero size",
            )?;
            check(
                e.child_inode.nlink == 2,
                "new directory image nlink is not 2",
            )?;
            check(
                e.child_inode.parent == Some(e.parent),
                "new directory image does not name its parent",
            )?;
        }
        FileType::Symlink => {
            check(e.child_inode.nlink == 1, "new symlink image nlink is not 1")?;
        }
        FileType::Fifo | FileType::Socket | FileType::CharDevice | FileType::BlockDevice => {
            check(
                e.child_inode.size == 0,
                "new special file image has a non-zero size",
            )?;
            check(
                e.child_inode.nlink == 1,
                "new special file image nlink is not 1",
            )?;
        }
    }
    check_added_cookie(e.cookie, &e.parent_inode)
}

fn validate_link(e: &Link) -> Result<()> {
    check_name(&e.name)?;
    check_image(&e.target_inode)?;
    check_dir_image(&e.parent_inode, "parent image is not a directory")?;
    check(
        e.target_inode.file_type != FileType::Directory,
        "LINK target is a directory",
    )?;
    check(
        e.target != e.parent && e.target != InodeId::ROOT,
        "LINK target is its own parent or the root",
    )?;
    check(
        e.target_inode.nlink >= 2 && e.target_inode.nlink <= LINK_MAX,
        "LINK target image nlink is not 2..=LINK_MAX",
    )?;
    check_added_cookie(e.cookie, &e.parent_inode)
}

fn check_survivor(
    survivor: Option<&InodeRecord>,
    file_type: FileType,
    msg: &'static str,
) -> Result<()> {
    if let Some(s) = survivor {
        check_image(s)?;
        check(
            s.file_type == file_type && s.nlink >= 1 && s.nlink < LINK_MAX,
            msg,
        )?;
    }
    Ok(())
}

fn validate_unlink(e: &Unlink) -> Result<()> {
    check_name(&e.name)?;
    check_dir_image(&e.parent_inode, "parent image is not a directory")?;
    check(
        e.victim != e.parent && e.victim != InodeId::ROOT,
        "removed inode is its own parent or the root",
    )?;
    check(
        e.victim_type != FileType::Directory,
        "UNLINK victim is a directory",
    )?;
    check(e.cookie >= MIN_COOKIE, "UNLINK cookie is below 3")?;
    check_survivor(
        e.survivor.as_ref(),
        e.victim_type,
        "UNLINK survivor image is not the victim with nlink at least 1",
    )
}

fn validate_rmdir(e: &Removal) -> Result<()> {
    check_name(&e.name)?;
    check_dir_image(&e.parent_inode, "parent image is not a directory")?;
    check(
        e.victim != e.parent && e.victim != InodeId::ROOT,
        "removed inode is its own parent or the root",
    )?;
    check(e.cookie >= MIN_COOKIE, "RMDIR cookie is below 3")
}

fn validate_rename(e: &Rename) -> Result<()> {
    check_name(&e.src_name)?;
    check_name(&e.dst_name)?;
    check_image(&e.moved_inode)?;
    check(
        e.moved_inode.file_type == e.entry_type,
        "RENAME entry type differs from the moved inode image",
    )?;
    if e.entry_type == FileType::Directory {
        // For a move within one directory `dst_dir` is also the source directory.
        check(
            e.moved_inode.parent == Some(e.dst_dir),
            "moved directory image does not name its new parent",
        )?;
    }
    check_dir_image(
        &e.src_dir_inode,
        "source directory image is not a directory",
    )?;
    let same_dir = e.src_dir == e.dst_dir;
    check(
        same_dir == e.dst_dir_inode.is_none(),
        "RENAME same-directory flag contradicts the directory ids",
    )?;
    if let Some(dst) = &e.dst_dir_inode {
        check_dir_image(dst, "destination directory image is not a directory")?;
    }
    check(
        !(same_dir && e.src_name == e.dst_name),
        "RENAME onto its own name",
    )?;
    let special = |id: InodeId| id == InodeId::ROOT || id == e.src_dir || id == e.dst_dir;
    check(
        !special(e.moved),
        "RENAME moves the root or one of its directories",
    )?;
    check(
        e.src_cookie >= MIN_COOKIE,
        "RENAME source cookie is below 3",
    )?;
    check_added_cookie(
        e.dst_cookie,
        e.dst_dir_inode.as_ref().unwrap_or(&e.src_dir_inode),
    )?;
    if let Some(rep) = &e.replaced {
        check(
            rep.id != e.moved && !special(rep.id),
            "RENAME replaces itself, the root or one of its directories",
        )?;
        check(
            rep.cookie >= MIN_COOKIE,
            "RENAME replaced cookie is below 3",
        )?;
        if e.entry_type == FileType::Directory {
            check(
                rep.file_type == FileType::Directory && rep.survivor.is_none(),
                "RENAME of a directory replaces something that is not a directory",
            )?;
        } else {
            check(
                rep.file_type != FileType::Directory,
                "RENAME of a non-directory replaces a directory",
            )?;
            check_survivor(
                rep.survivor.as_ref(),
                rep.file_type,
                "RENAME survivor image is not the replaced inode with nlink at least 1",
            )?;
        }
    }
    Ok(())
}

fn put_id(out: &mut Vec<u8>, id: InodeId) {
    out.extend_from_slice(&id.to_be_bytes());
}

fn put_name(out: &mut Vec<u8>, name: &[u8]) -> Result<()> {
    let len = u8::try_from(name.len()).map_err(|_| corrupt("name is longer than 255 bytes"))?;
    out.push(len);
    out.extend_from_slice(name);
    Ok(())
}

fn put_inode(out: &mut Vec<u8>, inode: &InodeRecord) -> Result<()> {
    let bytes = inode.encode();
    let len = u16::try_from(bytes.len()).map_err(|_| corrupt("inode image is too long"))?;
    out.extend_from_slice(&len.to_be_bytes());
    out.extend_from_slice(&bytes);
    Ok(())
}

/// Encodes a record as `(kind, payload)` for the journal position `lsn`.
///
/// An encrypted payload decodes only at `lsn`, so it must be written with the journal's
/// `append_at`. An unencrypted payload does not depend on `lsn`.
///
/// # Errors
///
/// Validation errors, RNG errors, or AEAD errors.
pub fn encode(record: &Record, lsn: Lsn, crypto: Option<&DatasetCrypto>) -> Result<(u16, Vec<u8>)> {
    validate(record)?;
    match record {
        Record::Init { format, .. } if format.is_encrypted() != crypto.is_some() => {
            return Err(Error::new(
                ErrorKind::InvalidConfig,
                "INIT FormatRecord encryption mode contradicts encode crypto context",
            ));
        }
        Record::SetProfile { format, .. } if format.is_encrypted() != crypto.is_some() => {
            return Err(Error::new(
                ErrorKind::InvalidConfig,
                "SET_PROFILE FormatRecord encryption mode contradicts encode crypto context",
            ));
        }
        Record::SetQuotaAccounting { format, .. } if format.is_encrypted() != crypto.is_some() => {
            return Err(Error::new(
                ErrorKind::InvalidConfig,
                "SET_QUOTA_ACCOUNTING FormatRecord encryption mode contradicts encode crypto context",
            ));
        }
        Record::SetDomain(_)
        | Record::EraseRequest(_)
        | Record::EraseCancel(_)
        | Record::Erase(_)
        | Record::EraseProgress(_)
            if crypto.is_none() =>
        {
            return Err(Error::new(
                ErrorKind::InvalidConfig,
                "erase domains need an encrypted dataset",
            ));
        }
        _ => {}
    }
    encode_unchecked(record, lsn, crypto)
}

/// The wire form without structural validation; tests use it to build payloads `decode` rejects.
#[cfg_attr(not(test), allow(dead_code, reason = "used by record tests"))]
fn encode_unchecked(
    record: &Record,
    lsn: Lsn,
    crypto: Option<&DatasetCrypto>,
) -> Result<(u16, Vec<u8>)> {
    let (domain_id, key_epoch) = record_domain_and_epoch(record);
    let (version, flags) = if crypto.is_some() {
        (PAYLOAD_VERSION_ENCRYPTED, FLAG_ENCRYPTED)
    } else {
        (PAYLOAD_VERSION, 0)
    };
    let mut outer = Vec::with_capacity(OUTER_HEADER_LEN + 128);
    outer.push(version);
    outer.push(flags);
    outer.extend_from_slice(&domain_id.to_bytes());
    outer.extend_from_slice(&key_epoch.to_be_bytes());

    if let Record::Charged { rows, inner } = record {
        let (inner_kind, inner_payload) = encode_unchecked(inner, lsn, crypto)?;
        outer.extend_from_slice(&inner_kind.to_be_bytes());
        let plain = encode_usage_rows(rows)?;
        match crypto {
            Some(c) => {
                let aad_key = meta_aad_key(KIND_CHARGED, domain_id, key_epoch, lsn);
                let sealed = c.with_rng(|rng| {
                    seal_meta_value(c.dataset_subkeys(), c.dataset_id(), &aad_key, &plain, rng)
                })?;
                put_bytes_u32(&mut outer, &sealed)?;
            }
            None => put_bytes_u32(&mut outer, &plain)?,
        }
        outer.extend_from_slice(&inner_payload);
        return Ok((KIND_CHARGED, outer));
    }

    if let Record::Write(e) = record {
        let mut meta = Vec::with_capacity(16 + 160);
        put_id(&mut meta, e.id);
        meta.extend_from_slice(&e.offset.to_be_bytes());
        put_inode(&mut meta, &e.inode)?;
        let env_bytes = if let Some(c) = crypto {
            let sub = c.domain_subkeys(e.inode.domain_id, e.inode.key_epoch)?;
            let (env, address, _tag) = c.with_rng(|rng| {
                seal_chunk(
                    SealChunkParams {
                        dataset_id: c.dataset_id(),
                        domain_id: e.inode.domain_id,
                        key_epoch: e.inode.key_epoch,
                        chunk_policy_id: 0,
                        aead_alg: AeadAlg::Aes256GcmHkdfSha256,
                        subkeys: Some(&sub),
                    },
                    &e.data,
                    rng,
                )
            })?;
            meta.extend_from_slice(address.as_bytes());
            let aad_key = meta_aad_key(KIND_WRITE, domain_id, key_epoch, lsn);
            let sealed_meta = c.with_rng(|rng| {
                seal_meta_value(c.dataset_subkeys(), c.dataset_id(), &aad_key, &meta, rng)
            })?;
            put_bytes_u32(&mut outer, &sealed_meta)?;
            env
        } else {
            outer.extend_from_slice(&meta);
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
            let mut unused = NoRng;
            let (env, _addr, _tag) = seal_chunk(
                SealChunkParams {
                    dataset_id: DatasetId::from_bytes([0u8; 16]),
                    domain_id: e.inode.domain_id,
                    key_epoch: e.inode.key_epoch,
                    chunk_policy_id: 0,
                    aead_alg: AeadAlg::None,
                    subkeys: None,
                },
                &e.data,
                &mut unused,
            )?;
            env
        };
        put_bytes_u32(&mut outer, &env_bytes)?;
        return Ok((KIND_WRITE, outer));
    }

    let mut body = Vec::new();
    let kind = match record {
        Record::Init {
            format,
            root_inode,
            limit,
        } => {
            put_format(&mut body, format);
            put_inode(&mut body, root_inode)?;
            body.extend_from_slice(&limit.to_be_bytes());
            KIND_INIT
        }
        Record::Alloc { limit } => {
            body.extend_from_slice(&limit.to_be_bytes());
            KIND_ALLOC
        }
        Record::RemoteCommit(rc) => {
            body.extend_from_slice(&rc.drained_lsn.get().to_be_bytes());
            let count = u32::try_from(rc.packs.len())
                .map_err(|_| corrupt("REMOTE_COMMIT pack count overflows u32"))?;
            body.extend_from_slice(&count.to_be_bytes());
            for p in &rc.packs {
                let encoded = p.encode()?;
                put_bytes_u32(&mut body, &encoded)?;
            }
            KIND_REMOTE_COMMIT
        }
        Record::RemoteGc(gc) => {
            let added_count = u32::try_from(gc.added_packs.len())
                .map_err(|_| corrupt("REMOTE_GC added count overflows u32"))?;
            body.extend_from_slice(&added_count.to_be_bytes());
            for p in &gc.added_packs {
                let encoded = p.encode()?;
                put_bytes_u32(&mut body, &encoded)?;
            }
            let removed_count = u32::try_from(gc.removed_pack_ids.len())
                .map_err(|_| corrupt("REMOTE_GC removed count overflows u32"))?;
            body.extend_from_slice(&removed_count.to_be_bytes());
            for &pid in &gc.removed_pack_ids {
                body.extend_from_slice(&pid.to_be_bytes());
            }
            KIND_REMOTE_GC
        }
        Record::Create(e) => {
            encode_new_entry(&mut body, e, crypto)?;
            KIND_CREATE
        }
        Record::Mkdir(e) => {
            encode_new_entry(&mut body, e, crypto)?;
            KIND_MKDIR
        }
        Record::Symlink(e) => {
            encode_new_entry(&mut body, e, crypto)?;
            KIND_SYMLINK
        }
        Record::Mknod(e) => {
            encode_new_entry(&mut body, e, crypto)?;
            KIND_MKNOD
        }
        Record::SetXattr(e) => {
            put_id(&mut body, e.id);
            body.push(e.ns.as_u8());
            let xv = XattrValue {
                name: e.name.clone(),
                value: e.value.clone(),
            }
            .encode()?;
            let wire = if let Some(c) = crypto {
                let sub = c.domain_subkeys(e.inode.domain_id, e.inode.key_epoch)?;
                c.with_rng(|rng| {
                    seal_domain_xattr(
                        &sub.data,
                        c.dataset_id(),
                        e.inode.domain_id,
                        e.inode.key_epoch,
                        e.id,
                        e.ns.as_u8(),
                        &xv,
                        rng,
                    )
                })?
            } else {
                xv
            };
            put_bytes_u32(&mut body, &wire)?;
            let wire_inode = seal_inode_for_wire(e.id, &e.inode, crypto)?;
            put_inode(&mut body, &wire_inode)?;
            KIND_SETXATTR
        }
        Record::RemoveXattr(e) => {
            put_id(&mut body, e.id);
            body.push(e.ns.as_u8());
            let wire = if let Some(c) = crypto {
                let sub = c.domain_subkeys(e.inode.domain_id, e.inode.key_epoch)?;
                c.with_rng(|rng| {
                    seal_domain_xattr(
                        &sub.data,
                        c.dataset_id(),
                        e.inode.domain_id,
                        e.inode.key_epoch,
                        e.id,
                        e.ns.as_u8(),
                        &e.name,
                        rng,
                    )
                })?
            } else {
                e.name.clone()
            };
            put_bytes_u32(&mut body, &wire)?;
            let wire_inode = seal_inode_for_wire(e.id, &e.inode, crypto)?;
            put_inode(&mut body, &wire_inode)?;
            KIND_REMOVEXATTR
        }
        Record::PunchHole(e) => {
            put_id(&mut body, e.id);
            body.extend_from_slice(&e.offset.to_be_bytes());
            body.extend_from_slice(&e.len.to_be_bytes());
            put_inode(&mut body, &e.inode)?;
            KIND_PUNCH_HOLE
        }
        Record::OrphanUnlink(e) => {
            put_id(&mut body, e.parent);
            put_name_wire(
                &mut body,
                e.parent,
                e.parent_inode.domain_id,
                e.parent_inode.key_epoch,
                &e.name,
                crypto,
            )?;
            put_id(&mut body, e.victim);
            body.extend_from_slice(&e.cookie.to_be_bytes());
            put_inode(&mut body, &e.parent_inode)?;
            put_inode(&mut body, &e.victim_inode)?;
            KIND_ORPHAN_UNLINK
        }
        Record::ReclaimOrphan { id } => {
            put_id(&mut body, *id);
            KIND_RECLAIM_ORPHAN
        }
        Record::SnapshotCreate(s) => {
            put_snapshot(&mut body, s)?;
            KIND_SNAPSHOT_CREATE
        }
        Record::SnapshotDelete(s) => {
            put_snapshot(&mut body, s)?;
            KIND_SNAPSHOT_DELETE
        }
        Record::SnapshotRestore {
            snapshot_id,
            new_restore_epoch,
        } => {
            body.extend_from_slice(&snapshot_id.to_be_bytes());
            body.extend_from_slice(&new_restore_epoch.to_be_bytes());
            KIND_SNAPSHOT_RESTORE
        }
        Record::SnapshotSeal(e) => {
            put_snapshot(&mut body, &e.record)?;
            let count = u32::try_from(e.domains.len())
                .map_err(|_| corrupt("SNAPSHOT_SEAL domain count"))?;
            body.extend_from_slice(&count.to_be_bytes());
            for (domain, root) in &e.domains {
                body.extend_from_slice(&domain.to_bytes());
                body.extend_from_slice(&root.encode());
            }
            KIND_SNAPSHOT_SEAL
        }
        Record::SnapshotKeep(s) => {
            put_snapshot(&mut body, s)?;
            KIND_SNAPSHOT_KEEP
        }
        Record::SetProfile {
            profile,
            unicode_version,
            format,
        } => {
            body.push(profile.as_u8());
            body.extend_from_slice(&unicode_version.to_be_bytes());
            put_format(&mut body, format);
            KIND_SET_PROFILE
        }
        Record::CasefoldRename {
            rename,
            replaced_name,
        } => {
            encode_rename(&mut body, rename, crypto)?;
            let dst_dom = rename
                .dst_dir_inode
                .as_ref()
                .map_or(rename.src_dir_inode.domain_id, |i| i.domain_id);
            let dst_ep = rename
                .dst_dir_inode
                .as_ref()
                .map_or(rename.src_dir_inode.key_epoch, |i| i.key_epoch);
            put_name_wire(
                &mut body,
                rename.dst_dir,
                dst_dom,
                dst_ep,
                replaced_name,
                crypto,
            )?;
            KIND_CASEFOLD_RENAME
        }
        Record::Link(e) => {
            put_id(&mut body, e.parent);
            put_name_wire(
                &mut body,
                e.parent,
                e.parent_inode.domain_id,
                e.parent_inode.key_epoch,
                &e.name,
                crypto,
            )?;
            put_id(&mut body, e.target);
            let wire_target = seal_inode_for_wire(e.target, &e.target_inode, crypto)?;
            put_inode(&mut body, &wire_target)?;
            put_inode(&mut body, &e.parent_inode)?;
            body.extend_from_slice(&e.cookie.to_be_bytes());
            KIND_LINK
        }
        Record::Unlink(e) => {
            put_id(&mut body, e.parent);
            put_name_wire(
                &mut body,
                e.parent,
                e.parent_inode.domain_id,
                e.parent_inode.key_epoch,
                &e.name,
                crypto,
            )?;
            put_id(&mut body, e.victim);
            body.push(e.victim_type.as_u8());
            body.extend_from_slice(&e.cookie.to_be_bytes());
            match &e.survivor {
                None => body.push(0),
                Some(s) => {
                    body.push(1);
                    let wire_s = seal_inode_for_wire(e.victim, s, crypto)?;
                    put_inode(&mut body, &wire_s)?;
                }
            }
            put_inode(&mut body, &e.parent_inode)?;
            KIND_UNLINK
        }
        Record::Rmdir(e) => {
            encode_removal(&mut body, e, crypto)?;
            KIND_RMDIR
        }
        Record::Rename(e) => {
            encode_rename(&mut body, e, crypto)?;
            KIND_RENAME
        }
        Record::Setattr(e) => {
            encode_setattr(&mut body, e, crypto)?;
            KIND_SETATTR
        }
        Record::SetAcl(e) => {
            put_id(&mut body, e.id);
            put_inode(&mut body, &seal_inode_for_wire(e.id, &e.inode, crypto)?)?;
            put_acl(&mut body, &e.acl)?;
            KIND_SET_ACL
        }
        Record::DeleteAcl(e) => {
            put_id(&mut body, e.id);
            put_inode(&mut body, &seal_inode_for_wire(e.id, &e.inode, crypto)?)?;
            KIND_DELETE_ACL
        }
        Record::SetattrAcl(e) => {
            encode_setattr(&mut body, &e.attrs, crypto)?;
            put_acl(&mut body, &e.acl)?;
            KIND_SETATTR_ACL
        }
        Record::CreateWithAcl(e) => {
            body.push(e.kind as u8);
            encode_new_entry(&mut body, &e.entry, crypto)?;
            put_acl(&mut body, &e.acl)?;
            KIND_CREATE_WITH_ACL
        }
        Record::SetQuotaAccounting { on, format } => {
            body.push(u8::from(*on));
            put_format(&mut body, format);
            KIND_SET_QUOTA_ACCOUNTING
        }
        Record::SetQuota { subject, limits } => {
            body.extend_from_slice(&subject.encode_limits_row_id());
            body.push(u8::from(limits.is_some()));
            if let Some(limits) = limits {
                body.extend_from_slice(&limits.encode()?);
            }
            KIND_SET_QUOTA
        }
        Record::SetDomain(e) => {
            put_id(&mut body, e.dir);
            put_inode(&mut body, &e.inode)?;
            body.extend_from_slice(&e.row.encode());
            KIND_SET_DOMAIN
        }
        Record::EraseRequest(e) => {
            encode_erase_step(&mut body, e)?;
            KIND_ERASE_REQUEST
        }
        Record::EraseCancel(e) => {
            encode_erase_step(&mut body, e)?;
            KIND_ERASE_CANCEL
        }
        Record::Erase(e) => {
            encode_erase_step(&mut body, &e.step)?;
            body.push(u8::from(e.entry.is_some()));
            if let Some(entry) = &e.entry {
                encode_removal(&mut body, entry, crypto)?;
            }
            KIND_ERASE
        }
        Record::EraseProgress(e) => {
            encode_erase_step(&mut body, e)?;
            KIND_ERASE_PROGRESS
        }
        Record::Write(_) | Record::Charged { .. } => {
            return Err(corrupt("unreachable record variant"));
        }
    };

    if let Some(c) = crypto {
        let aad_key = meta_aad_key(kind, domain_id, key_epoch, lsn);
        let sealed = c.with_rng(|rng| {
            seal_meta_value(c.dataset_subkeys(), c.dataset_id(), &aad_key, &body, rng)
        })?;
        outer.extend_from_slice(&sealed);
    } else {
        outer.extend_from_slice(&body);
    }
    Ok((kind, outer))
}

fn encode_removal(out: &mut Vec<u8>, e: &Removal, crypto: Option<&DatasetCrypto>) -> Result<()> {
    put_id(out, e.parent);
    put_name_wire(
        out,
        e.parent,
        e.parent_inode.domain_id,
        e.parent_inode.key_epoch,
        &e.name,
        crypto,
    )?;
    put_id(out, e.victim);
    out.extend_from_slice(&e.cookie.to_be_bytes());
    put_inode(out, &e.parent_inode)
}

fn encode_setattr(out: &mut Vec<u8>, e: &Setattr, crypto: Option<&DatasetCrypto>) -> Result<()> {
    put_id(out, e.id);
    put_inode(out, &seal_inode_for_wire(e.id, &e.inode, crypto)?)?;
    out.push(if e.size_changed { SETATTR_SIZE_BIT } else { 0 });
    Ok(())
}

fn encode_new_entry(out: &mut Vec<u8>, e: &NewEntry, crypto: Option<&DatasetCrypto>) -> Result<()> {
    put_id(out, e.parent);
    put_name_wire(
        out,
        e.parent,
        e.parent_inode.domain_id,
        e.parent_inode.key_epoch,
        &e.name,
        crypto,
    )?;
    put_id(out, e.child);
    let wire_child = seal_inode_for_wire(e.child, &e.child_inode, crypto)?;
    put_inode(out, &wire_child)?;
    put_inode(out, &e.parent_inode)?;
    out.extend_from_slice(&e.cookie.to_be_bytes());
    Ok(())
}

fn encode_rename(out: &mut Vec<u8>, e: &Rename, crypto: Option<&DatasetCrypto>) -> Result<()> {
    let dst_dom = e
        .dst_dir_inode
        .as_ref()
        .map_or(e.src_dir_inode.domain_id, |i| i.domain_id);
    let dst_ep = e
        .dst_dir_inode
        .as_ref()
        .map_or(e.src_dir_inode.key_epoch, |i| i.key_epoch);
    put_id(out, e.src_dir);
    put_name_wire(
        out,
        e.src_dir,
        e.src_dir_inode.domain_id,
        e.src_dir_inode.key_epoch,
        &e.src_name,
        crypto,
    )?;
    out.extend_from_slice(&e.src_cookie.to_be_bytes());
    put_inode(out, &e.src_dir_inode)?;
    match &e.dst_dir_inode {
        None => out.push(1),
        Some(inode) => {
            out.push(0);
            put_inode(out, inode)?;
        }
    }
    put_id(out, e.dst_dir);
    put_name_wire(out, e.dst_dir, dst_dom, dst_ep, &e.dst_name, crypto)?;
    out.extend_from_slice(&e.dst_cookie.to_be_bytes());
    put_id(out, e.moved);
    let wire_moved = seal_inode_for_wire(e.moved, &e.moved_inode, crypto)?;
    put_inode(out, &wire_moved)?;
    match &e.replaced {
        None => out.push(0),
        Some(rep) => {
            out.push(1);
            put_id(out, rep.id);
            out.extend_from_slice(&rep.cookie.to_be_bytes());
            out.push(rep.file_type.as_u8());
            match &rep.survivor {
                None => out.push(0),
                Some(s) => {
                    out.push(1);
                    let wire_s = seal_inode_for_wire(rep.id, s, crypto)?;
                    put_inode(out, &wire_s)?;
                }
            }
        }
    }
    out.push(e.entry_type.as_u8());
    Ok(())
}

/// Maps a record to its engine and data effects (`WP-2.1b`), in application order.
#[must_use]
pub fn effects(record: &Record) -> Effects {
    let mut fx = Effects::default();
    match record {
        Record::Init {
            format,
            root_inode,
            limit,
        } => {
            fx.engine
                .push(EngineEffect::PutFormat(format.encode().to_vec()));
            fx.engine.push(EngineEffect::PutDomain(
                format.default_domain,
                DomainRecord::new_dataset_root(Lsn::new(1))
                    .encode()
                    .to_vec(),
            ));
            put_inode_effect(&mut fx, InodeId::ROOT, root_inode);
            fx.engine.push(EngineEffect::PutAllocLimit(*limit));
            fx.engine.push(EngineEffect::PutCheckpoint(0));
        }
        Record::Alloc { limit } => fx.engine.push(EngineEffect::PutAllocLimit(*limit)),
        Record::RemoteCommit(rc) => {
            for p in &rc.packs {
                fx.engine.push(EngineEffect::PutRemotePack(p.clone()));
            }
            fx.engine
                .push(EngineEffect::PutDrained(rc.drained_lsn.get()));
        }
        Record::RemoteGc(gc) => {
            for p in &gc.added_packs {
                fx.engine.push(EngineEffect::PutRemotePack(p.clone()));
            }
            for &pid in &gc.removed_pack_ids {
                fx.engine.push(EngineEffect::DeleteRemotePack(pid));
            }
        }
        Record::Create(e) => {
            new_entry_effects(&mut fx, e);
            fx.data.push(DataEffect::CreateEmpty(e.child));
        }
        Record::Mkdir(e) | Record::Symlink(e) | Record::Mknod(e) => new_entry_effects(&mut fx, e),
        Record::SetXattr(e) => {
            fx.engine.push(EngineEffect::PutXattr {
                ino: e.id,
                domain_id: e.inode.domain_id,
                key_epoch: e.inode.key_epoch,
                ns: e.ns,
                name: e.name.clone(),
                value: e.value.clone(),
            });
            put_inode_effect(&mut fx, e.id, &e.inode);
        }
        Record::RemoveXattr(e) => {
            fx.engine.push(EngineEffect::DeleteXattr {
                ino: e.id,
                domain_id: e.inode.domain_id,
                key_epoch: e.inode.key_epoch,
                ns: e.ns,
                name: e.name.clone(),
            });
            put_inode_effect(&mut fx, e.id, &e.inode);
        }
        Record::PunchHole(e) => {
            put_inode_effect(&mut fx, e.id, &e.inode);
            fx.data.push(DataEffect::PunchHole(e.id, e.offset, e.len));
        }
        Record::OrphanUnlink(e) => {
            fx.engine.push(EngineEffect::DeleteDirent {
                parent: e.parent,
                parent_domain: e.parent_inode.domain_id,
                parent_key_epoch: e.parent_inode.key_epoch,
                name: e.name.clone(),
                cookie: e.cookie,
            });
            put_inode_effect(&mut fx, e.victim, &e.victim_inode);
            fx.engine.push(EngineEffect::PutOrphan(e.victim));
            put_inode_effect(&mut fx, e.parent, &e.parent_inode);
        }
        Record::ReclaimOrphan { id } => {
            fx.engine.push(EngineEffect::DeleteOrphan(*id));
            fx.engine.push(EngineEffect::DeleteAllXattrs(*id));
            fx.engine.push(EngineEffect::DeleteAcl(*id));
            fx.engine.push(EngineEffect::DeleteInode(*id));
            fx.data.push(DataEffect::Remove(*id));
        }
        Record::SnapshotCreate(s) | Record::SnapshotDelete(s) | Record::SnapshotKeep(s) => {
            fx.engine.push(EngineEffect::PutSnapshot(s.clone()));
        }
        Record::SnapshotRestore {
            snapshot_id,
            new_restore_epoch,
        } => fx
            .engine
            .push(EngineEffect::PutSnapshotGlobal(SnapshotGlobal {
                restore_epoch: *new_restore_epoch,
                restoring_id: Some(*snapshot_id),
            })),
        Record::SnapshotSeal(e) => {
            fx.engine.push(EngineEffect::PutSnapshot(e.record.clone()));
            for (domain, root) in &e.domains {
                fx.engine.push(EngineEffect::PutSnapshotDomain(
                    e.record.snapshot_id,
                    *domain,
                    *root,
                ));
            }
        }
        Record::SetProfile {
            profile,
            unicode_version,
            format,
        } => {
            let prec = ProfileRecord {
                profile: *profile,
                unicode_version: *unicode_version,
            };
            fx.engine
                .push(EngineEffect::PutFormat(format.encode().to_vec()));
            fx.engine
                .push(EngineEffect::PutProfile(prec.encode().to_vec()));
            fx.engine
                .push(EngineEffect::RebuildCasefoldIndex(profile.uses_casefold()));
        }
        Record::CasefoldRename {
            rename,
            replaced_name,
        } => casefold_rename_effects(&mut fx, rename, replaced_name),
        Record::Link(e) => {
            fx.engine.push(EngineEffect::PutDirent {
                parent: e.parent,
                parent_domain: e.parent_inode.domain_id,
                parent_key_epoch: e.parent_inode.key_epoch,
                name: e.name.clone(),
                child: e.target,
                file_type: e.target_inode.file_type.as_u8(),
                cookie: e.cookie,
            });
            put_inode_effect(&mut fx, e.target, &e.target_inode);
            put_inode_effect(&mut fx, e.parent, &e.parent_inode);
        }
        Record::Unlink(e) => {
            fx.engine.push(EngineEffect::DeleteDirent {
                parent: e.parent,
                parent_domain: e.parent_inode.domain_id,
                parent_key_epoch: e.parent_inode.key_epoch,
                name: e.name.clone(),
                cookie: e.cookie,
            });
            victim_effects(&mut fx, e.victim, e.victim_type, e.survivor.as_ref());
            put_inode_effect(&mut fx, e.parent, &e.parent_inode);
        }
        Record::Rmdir(e) => {
            fx.engine.push(delete_removed_entry(e));
            fx.engine.push(EngineEffect::DeleteAllXattrs(e.victim));
            fx.engine.push(EngineEffect::DeleteAcl(e.victim));
            fx.engine.push(EngineEffect::DeleteInode(e.victim));
            put_inode_effect(&mut fx, e.parent, &e.parent_inode);
        }
        Record::Rename(e) => rename_effects(&mut fx, e),
        Record::Setattr(e) => setattr_effects(&mut fx, e),
        Record::SetAcl(e) => {
            fx.engine.push(EngineEffect::PutAcl(e.id, e.acl.clone()));
            put_inode_effect(&mut fx, e.id, &e.inode);
        }
        Record::DeleteAcl(e) => {
            fx.engine.push(EngineEffect::DeleteAcl(e.id));
            put_inode_effect(&mut fx, e.id, &e.inode);
        }
        Record::SetattrAcl(e) => {
            fx.engine
                .push(EngineEffect::PutAcl(e.attrs.id, e.acl.clone()));
            setattr_effects(&mut fx, &e.attrs);
        }
        Record::CreateWithAcl(e) => {
            fx.engine
                .push(EngineEffect::PutAcl(e.entry.child, e.acl.clone()));
            new_entry_effects(&mut fx, &e.entry);
            if e.kind == CreateAclKind::Create {
                fx.data.push(DataEffect::CreateEmpty(e.entry.child));
            }
        }
        Record::SetQuotaAccounting { on, format } => {
            fx.engine
                .push(EngineEffect::PutFormat(format.encode().to_vec()));
            fx.engine.push(EngineEffect::RebuildQuota(*on));
        }
        Record::SetQuota { subject, limits } => fx.engine.push(match limits {
            Some(limits) => EngineEffect::PutQuotaLimits(*subject, *limits),
            None => EngineEffect::DeleteQuotaLimits(*subject),
        }),
        Record::Charged { rows, inner } => {
            fx = effects(inner);
            fx.engine.extend(usage_effects(rows));
        }
        Record::SetDomain(e) => {
            let domain = e.inode.domain_id;
            let row = e.row.encode().to_vec();
            fx.engine.push(EngineEffect::PutDomain(domain, row));
            fx.engine.push(EngineEffect::PutDomainRoot(
                domain,
                DomainRoot { inode: e.dir },
            ));
            put_inode_effect(&mut fx, e.dir, &e.inode);
        }
        Record::EraseRequest(e) | Record::EraseCancel(e) | Record::EraseProgress(e) => {
            erase_step_effects(&mut fx, e);
        }
        Record::Erase(e) => {
            erase_step_effects(&mut fx, &e.step);
            if let Some(entry) = &e.entry {
                fx.engine.extend(domain_entry_effects(entry));
            }
        }
        Record::Write(e) => {
            put_inode_effect(&mut fx, e.id, &e.inode);
            fx.data
                .push(DataEffect::WriteAt(e.id, e.offset, e.data.clone()));
        }
    }
    fx
}

/// The engine effects of the usage rows of a [`Record::Charged`].
pub(crate) fn usage_effects(rows: &[QuotaUsageRow]) -> impl Iterator<Item = EngineEffect> {
    rows.iter().map(|(subject, usage)| match usage {
        Some(usage) => EngineEffect::PutQuotaUsage(*subject, *usage),
        None => EngineEffect::DeleteQuotaUsage(*subject),
    })
}

impl Record {
    /// The operation itself: the wrapped record of a [`Record::Charged`], else `self`.
    #[must_use]
    pub fn inner(&self) -> &Self {
        match self {
            Self::Charged { inner, .. } => inner,
            _ => self,
        }
    }
}

fn put_inode_effect(fx: &mut Effects, id: InodeId, inode: &InodeRecord) {
    fx.engine.push(EngineEffect::PutInode(id, inode.encode()));
}

fn delete_removed_entry(e: &Removal) -> EngineEffect {
    EngineEffect::DeleteDirent {
        parent: e.parent,
        parent_domain: e.parent_inode.domain_id,
        parent_key_epoch: e.parent_inode.key_epoch,
        name: e.name.clone(),
        cookie: e.cookie,
    }
}

/// The root of an erased domain leaves its parent directory. Its inode stays for the purge.
pub(crate) fn domain_entry_effects(entry: &Removal) -> [EngineEffect; 2] {
    [
        delete_removed_entry(entry),
        EngineEffect::PutInode(entry.parent, entry.parent_inode.encode()),
    ]
}

fn erase_step_effects(fx: &mut Effects, e: &EraseStep) {
    fx.engine
        .push(EngineEffect::PutEraseJob(Box::new(e.job.clone())));
    for (domain, row) in e.job.covered_domains().iter().zip(&e.rows) {
        fx.engine
            .push(EngineEffect::PutDomain(*domain, row.encode().to_vec()));
    }
}

fn setattr_effects(fx: &mut Effects, e: &Setattr) {
    put_inode_effect(fx, e.id, &e.inode);
    if e.size_changed {
        fx.data.push(DataEffect::Truncate(e.id, e.inode.size));
    }
}

/// A name of a file or symlink went: the inode stays as `survivor` or goes (with its host file
/// when it is a regular file, R-MB3-23).
fn victim_effects(
    fx: &mut Effects,
    id: InodeId,
    file_type: FileType,
    survivor: Option<&InodeRecord>,
) {
    if let Some(s) = survivor {
        put_inode_effect(fx, id, s);
    } else {
        fx.engine.push(EngineEffect::DeleteAllXattrs(id));
        fx.engine.push(EngineEffect::DeleteAcl(id));
        fx.engine.push(EngineEffect::DeleteInode(id));
        if file_type == FileType::Regular {
            fx.data.push(DataEffect::Remove(id));
        }
    }
}

fn new_entry_effects(fx: &mut Effects, e: &NewEntry) {
    put_inode_effect(fx, e.child, &e.child_inode);
    fx.engine.push(EngineEffect::PutDirent {
        parent: e.parent,
        parent_domain: e.parent_inode.domain_id,
        parent_key_epoch: e.parent_inode.key_epoch,
        name: e.name.clone(),
        child: e.child,
        file_type: e.child_inode.file_type.as_u8(),
        cookie: e.cookie,
    });
    put_inode_effect(fx, e.parent, &e.parent_inode);
}

fn rename_effects(fx: &mut Effects, e: &Rename) {
    let dst_dom = e
        .dst_dir_inode
        .as_ref()
        .map_or(e.src_dir_inode.domain_id, |i| i.domain_id);
    let dst_ep = e
        .dst_dir_inode
        .as_ref()
        .map_or(e.src_dir_inode.key_epoch, |i| i.key_epoch);
    fx.engine.push(EngineEffect::DeleteDirent {
        parent: e.src_dir,
        parent_domain: e.src_dir_inode.domain_id,
        parent_key_epoch: e.src_dir_inode.key_epoch,
        name: e.src_name.clone(),
        cookie: e.src_cookie,
    });
    fx.engine.push(EngineEffect::PutDirent {
        parent: e.dst_dir,
        parent_domain: dst_dom,
        parent_key_epoch: dst_ep,
        name: e.dst_name.clone(),
        child: e.moved,
        file_type: e.entry_type.as_u8(),
        cookie: e.dst_cookie,
    });
    put_inode_effect(fx, e.moved, &e.moved_inode);
    put_inode_effect(fx, e.src_dir, &e.src_dir_inode);
    if let Some(inode) = &e.dst_dir_inode {
        put_inode_effect(fx, e.dst_dir, inode);
    }
    if let Some(rep) = &e.replaced {
        fx.engine.push(EngineEffect::DeleteCookie {
            parent: e.dst_dir,
            cookie: rep.cookie,
        });
        victim_effects(fx, rep.id, rep.file_type, rep.survivor.as_ref());
    }
}

fn casefold_rename_effects(fx: &mut Effects, e: &Rename, replaced_name: &[u8]) {
    let dst_dom = e
        .dst_dir_inode
        .as_ref()
        .map_or(e.src_dir_inode.domain_id, |i| i.domain_id);
    let dst_ep = e
        .dst_dir_inode
        .as_ref()
        .map_or(e.src_dir_inode.key_epoch, |i| i.key_epoch);
    fx.engine.push(EngineEffect::DeleteDirent {
        parent: e.src_dir,
        parent_domain: e.src_dir_inode.domain_id,
        parent_key_epoch: e.src_dir_inode.key_epoch,
        name: e.src_name.clone(),
        cookie: e.src_cookie,
    });
    if let Some(rep) = &e.replaced {
        fx.engine.push(EngineEffect::DeleteDirent {
            parent: e.dst_dir,
            parent_domain: dst_dom,
            parent_key_epoch: dst_ep,
            name: replaced_name.to_vec(),
            cookie: rep.cookie,
        });
    }
    fx.engine.push(EngineEffect::PutDirent {
        parent: e.dst_dir,
        parent_domain: dst_dom,
        parent_key_epoch: dst_ep,
        name: e.dst_name.clone(),
        child: e.moved,
        file_type: e.entry_type.as_u8(),
        cookie: e.dst_cookie,
    });
    put_inode_effect(fx, e.moved, &e.moved_inode);
    put_inode_effect(fx, e.src_dir, &e.src_dir_inode);
    if let Some(inode) = &e.dst_dir_inode {
        put_inode_effect(fx, e.dst_dir, inode);
    }
    if let Some(rep) = &e.replaced {
        victim_effects(fx, rep.id, rep.file_type, rep.survivor.as_ref());
    }
}

#[cfg(test)]
mod tests {
    use nerofs_core::crypto::{DatasetKey, DomainKey};
    use nerofs_core::id::{DatasetId, DomainId, Generation, KeyEpoch};
    use nerofs_core::rand::{Rng, SeededRng};
    use nerofs_core::time::Timestamp;
    use nerofs_metadata::schema::{FormatRecord, Mode};
    use nerofs_metadata::snapshot::{KEPT_FOR_GOOD, SnapshotRoot};

    use super::*;

    const DOM: DomainId = DomainId::from_bytes([0x44; 16]);
    const DS: DatasetId = DatasetId::from_bytes([0x11; 16]);

    const LSN: Lsn = Lsn::new(7);

    fn encode(r: &Record, c: Option<&DatasetCrypto>) -> Result<(u16, Vec<u8>)> {
        super::encode(r, LSN, c)
    }

    fn decode(kind: u16, payload: &[u8], c: Option<&DatasetCrypto>) -> Result<Record> {
        super::decode(kind, payload, LSN, c)
    }

    fn id(n: u64) -> InodeId {
        InodeId::new(n).unwrap()
    }

    fn ts() -> Timestamp {
        Timestamp::new(100, 200).unwrap()
    }

    fn make_crypto(seed: u64) -> DatasetCrypto {
        let mut rng = SeededRng::new(seed);
        let dk = DatasetKey::random(&mut rng).unwrap();
        let domk = DomainKey::random(&mut rng).unwrap();
        DatasetCrypto::new_single_domain(DS, DOM, &dk, &domk, Box::new(SeededRng::new(seed + 1)))
            .unwrap()
    }

    fn base(file_type: FileType, size: u64, nlink: u32, change: u64) -> InodeRecord {
        InodeRecord {
            file_type,
            mode: Mode::new(0o644).unwrap(),
            uid: 1,
            gid: 2,
            size,
            nlink,
            generation: Generation::INITIAL,
            change,
            parent: None,
            atime: ts(),
            mtime: ts(),
            ctime: ts(),
            btime: ts(),
            domain_id: DOM,
            key_epoch: KeyEpoch::INITIAL,
            target: None,
            target_encrypted: false,
            label: None,
            object_locator: false,
            create_verifier: None,
            rdev: None,
        }
    }

    fn file(size: u64, nlink: u32, change: u64) -> InodeRecord {
        base(FileType::Regular, size, nlink, change)
    }

    fn dir(size: u64, change: u64, parent: u64) -> InodeRecord {
        InodeRecord {
            parent: Some(id(parent)),
            ..base(FileType::Directory, size, 2, change)
        }
    }

    fn symlink_ino(target: &[u8]) -> InodeRecord {
        InodeRecord {
            target: Some(target.to_vec()),
            ..base(FileType::Symlink, target.len() as u64, 1, 1)
        }
    }

    fn all_variants(encrypted: bool) -> Vec<Record> {
        let fmt = if encrypted {
            FormatRecord::current_encrypted(DS, DOM)
        } else {
            FormatRecord::current_unencrypted(DS, DOM)
        };
        let mut all = vec![
            Record::Init {
                format: fmt,
                root_inode: dir(0, 1, 1),
                limit: 2,
            },
            Record::Alloc { limit: 1026 },
            Record::Create(NewEntry {
                parent: id(1),
                name: b"file.txt".to_vec(),
                child: id(2),
                child_inode: file(0, 1, 1),
                parent_inode: dir(1, 2, 1),
                cookie: 3,
            }),
            Record::Mkdir(NewEntry {
                parent: id(1),
                name: b"subdir".to_vec(),
                child: id(3),
                child_inode: dir(0, 1, 1),
                parent_inode: dir(2, 3, 1),
                cookie: 4,
            }),
            Record::Symlink(NewEntry {
                parent: id(1),
                name: b"sym".to_vec(),
                child: id(4),
                child_inode: symlink_ino(b"../target/path"),
                parent_inode: dir(3, 4, 1),
                cookie: 5,
            }),
            Record::Link(Link {
                parent: id(1),
                name: b"hard".to_vec(),
                target: id(2),
                target_inode: file(5, 2, 2),
                parent_inode: dir(4, 5, 1),
                cookie: 6,
            }),
            Record::Unlink(Unlink {
                parent: id(1),
                name: b"hard".to_vec(),
                victim: id(2),
                victim_type: FileType::Regular,
                cookie: 6,
                survivor: Some(file(5, 1, 3)),
                parent_inode: dir(3, 6, 1),
            }),
            Record::Rmdir(Removal {
                parent: id(1),
                name: b"subdir".to_vec(),
                victim: id(3),
                cookie: 4,
                parent_inode: dir(2, 7, 1),
            }),
            Record::Rename(Rename {
                src_dir: id(1),
                src_name: b"file.txt".to_vec(),
                src_cookie: 3,
                dst_dir: id(1),
                dst_name: b"renamed.txt".to_vec(),
                dst_cookie: 9,
                moved: id(2),
                moved_inode: file(5, 1, 4),
                src_dir_inode: dir(2, 8, 1),
                dst_dir_inode: None,
                replaced: Some(Replaced {
                    id: id(4),
                    cookie: 5,
                    file_type: FileType::Symlink,
                    survivor: None,
                }),
                entry_type: FileType::Regular,
            }),
            Record::Setattr(Setattr {
                id: id(2),
                inode: file(10, 1, 5),
                size_changed: true,
            }),
            Record::Write(Write {
                id: id(2),
                offset: 3,
                inode: file(20, 1, 6),
                data: b"secret-write-data".to_vec(),
            }),
            Record::SetAcl(SetAcl {
                id: id(4),
                inode: symlink_ino(b"../target/path"),
                acl: Acl::from_mode(0o644, false),
            }),
            Record::DeleteAcl(DeleteAcl {
                id: id(4),
                inode: symlink_ino(b"../target/path"),
            }),
            Record::SetattrAcl(SetattrAcl {
                attrs: Setattr {
                    id: id(2),
                    inode: file(10, 1, 7),
                    size_changed: true,
                },
                acl: Acl::from_mode(0o644, false),
            }),
            with_acl(CreateAclKind::Create, file(0, 1, 1)),
            with_acl(CreateAclKind::Mkdir, dir(0, 1, 1)),
            with_acl(CreateAclKind::Symlink, symlink_ino(b"t")),
            with_acl(CreateAclKind::Mknod, base(FileType::Fifo, 0, 1, 1)),
            Record::SnapshotCreate(snapshot(SnapshotState::Live, None)),
            Record::SnapshotDelete(snapshot(SnapshotState::Deleting, Some(ROOT_OF_TWO))),
            Record::SnapshotRestore {
                snapshot_id: 41,
                new_restore_epoch: 1,
            },
            Record::SnapshotSeal(seal()),
            Record::SnapshotKeep(SnapshotRecord {
                origin: SnapshotOrigin::Schedule,
                keep_until: Some(KEPT_FOR_GOOD),
                ..snapshot(SnapshotState::Live, Some(ROOT_OF_TWO))
            }),
            Record::SnapshotKeep(SnapshotRecord {
                origin: SnapshotOrigin::Schedule,
                keep_until: None,
                ..snapshot(SnapshotState::Live, None)
            }),
            Record::SetQuotaAccounting {
                on: true,
                format: fmt.with_quota(true),
            },
            Record::SetQuotaAccounting {
                on: false,
                format: fmt,
            },
            Record::SetQuota {
                subject: QuotaSubject::User(10),
                limits: Some(some_limits()),
            },
            Record::SetQuota {
                subject: QuotaSubject::Dataset,
                limits: None,
            },
            charged_write(),
            Record::Charged {
                rows: vec![(QuotaSubject::Dataset, Some(QuotaUsage::default()))],
                inner: Box::new(with_acl(CreateAclKind::Create, file(0, 1, 1))),
            },
        ];
        if encrypted {
            all.extend(erase_variants());
        }
        all
    }

    const SECRET: DomainId = DomainId::from_bytes([0x55; 16]);
    const INNER: DomainId = DomainId::from_bytes([0x22; 16]);

    fn set_domain() -> SetDomain {
        SetDomain {
            dir: id(3),
            inode: InodeRecord {
                domain_id: SECRET,
                ..dir(0, 2, 1)
            },
            row: domain_row(DomainState::Active, Lsn::ZERO),
        }
    }

    fn domain_row(state: DomainState, erase_lsn: Lsn) -> DomainRecord {
        DomainRecord {
            kind: DomainKind::Directory,
            state,
            key_epoch: KeyEpoch::INITIAL,
            parent_domain: Some(DOM),
            create_lsn: LSN,
            erase_lsn,
        }
    }

    fn erase_step(job: EraseJob) -> EraseStep {
        let row = domain_row(job.domain_state(), job.seal_lsn);
        EraseStep {
            rows: vec![row; job.covered_domains().len()],
            job,
        }
    }

    fn erase_seal(entry: bool) -> EraseSeal {
        let job = EraseJob::request(Lsn::new(5), SECRET, 1_000, 100).unwrap();
        let sealed = job.seal(LSN, 1_100, vec![SECRET, INNER]).unwrap();
        EraseSeal {
            step: erase_step(sealed),
            entry: entry.then(|| Removal {
                parent: id(1),
                name: b"secret".to_vec(),
                victim: id(3),
                cookie: 4,
                parent_inode: dir(2, 7, 1),
            }),
        }
    }

    fn erase_variants() -> Vec<Record> {
        let request = EraseJob::request(LSN, SECRET, 1_000, 100).unwrap();
        let deleted = erase_seal(false).step.job.keys_deleted(1_200).unwrap();
        vec![
            Record::SetDomain(set_domain()),
            Record::EraseRequest(erase_step(request.clone())),
            Record::EraseCancel(erase_step(request.cancel(1_050).unwrap())),
            Record::Erase(erase_seal(true)),
            Record::Erase(erase_seal(false)),
            Record::EraseProgress(erase_step(deleted.clone())),
            Record::EraseProgress(erase_step(deleted.purged(1_300).unwrap())),
        ]
    }

    const ROOT_OF_TWO: SnapshotRoot = SnapshotRoot {
        root: [0xAB; 32],
        inode_count: 5,
        row_count: 17,
        domain_count: 2,
    };

    fn snapshot(state: SnapshotState, sealed: Option<SnapshotRoot>) -> SnapshotRecord {
        SnapshotRecord {
            state,
            origin: nerofs_metadata::snapshot::SnapshotOrigin::Alarm,
            keep_until: Timestamp::new(9, 0),
            snapshot_id: 41,
            alloc_next: 12,
            created: Timestamp::UNIX_EPOCH,
            hold_mode: HoldMode::None,
            hold_until: None,
            profile: SemanticProfile::Posix,
            sealed,
            name: "daily".to_owned(),
        }
    }

    fn seal() -> SnapshotSeal {
        let sub = |inode_count, b| SnapshotDomainRoot {
            inode_count,
            subroot: [b; 32],
        };
        SnapshotSeal {
            record: snapshot(SnapshotState::Live, Some(ROOT_OF_TWO)),
            domains: vec![
                (DomainId::from_bytes([1; 16]), sub(2, 1)),
                (DomainId::from_bytes([2; 16]), sub(3, 2)),
            ],
        }
    }

    #[test]
    fn snapshot_records_refuse_contradictions() {
        let refused = |rec: &Record| {
            assert_eq!(encode(rec, None).unwrap_err().kind(), ErrorKind::Corrupt);
            let (k, p) = encode_unchecked(rec, LSN, None).unwrap();
            assert_eq!(decode(k, &p, None).unwrap_err().kind(), ErrorKind::Corrupt);
        };
        let live = snapshot(SnapshotState::Live, None);
        refused(&Record::SnapshotCreate(snapshot(
            SnapshotState::Deleting,
            None,
        )));
        refused(&Record::SnapshotCreate(snapshot(
            SnapshotState::Live,
            Some(ROOT_OF_TWO),
        )));
        refused(&Record::SnapshotDelete(live.clone()));
        refused(&Record::SnapshotDelete(SnapshotRecord {
            hold_mode: HoldMode::Governance,
            hold_until: Some(Timestamp::from_unix_nanos(9)),
            state: SnapshotState::Deleting,
            ..live.clone()
        }));
        // The alarm took it, a schedule took it but it is deleted, and an end other than never.
        let kept = SnapshotRecord {
            origin: SnapshotOrigin::Schedule,
            keep_until: Some(KEPT_FOR_GOOD),
            ..live.clone()
        };
        refused(&Record::SnapshotKeep(SnapshotRecord {
            origin: SnapshotOrigin::Alarm,
            ..kept.clone()
        }));
        refused(&Record::SnapshotKeep(SnapshotRecord {
            state: SnapshotState::Deleting,
            ..kept.clone()
        }));
        refused(&Record::SnapshotKeep(SnapshotRecord {
            keep_until: Timestamp::new(9, 0),
            ..kept
        }));
        for (snapshot_id, new_restore_epoch) in [(0, 1), (41, 0), (41, MAX_RESTORE_EPOCH + 1)] {
            refused(&Record::SnapshotRestore {
                snapshot_id,
                new_restore_epoch,
            });
        }
        let bad_seal = |f: &dyn Fn(&mut SnapshotSeal)| {
            let mut e = seal();
            f(&mut e);
            refused(&Record::SnapshotSeal(e));
        };
        bad_seal(&|e| e.record.sealed = None);
        bad_seal(&|e| e.record.state = SnapshotState::Deleting);
        bad_seal(&|e| e.domains.reverse());
        bad_seal(&|e| e.domains.truncate(1));
        bad_seal(&|e| e.domains[0].1.inode_count = 1);
        bad_seal(&|e| e.domains[1].0 = e.domains[0].0);
    }

    fn some_limits() -> QuotaLimits {
        QuotaLimits {
            bytes: Some(0x0102),
            inodes: None,
        }
    }

    fn charged_write() -> Record {
        let usage = QuotaUsage {
            bytes: 20,
            inodes: 3,
        };
        Record::Charged {
            rows: vec![
                (QuotaSubject::Dataset, Some(usage)),
                (QuotaSubject::User(10), None),
            ],
            inner: Box::new(Record::Write(Write {
                id: id(2),
                offset: 3,
                inode: file(20, 1, 6),
                data: b"secret-write-data".to_vec(),
            })),
        }
    }

    /// The wire bytes of the quota records, built by hand from `WP-2.5a` §4.2.
    #[test]
    fn quota_records_golden_bytes() {
        let header = [&[PAYLOAD_VERSION, 0][..], &[0; 20]].concat();
        let check = |rec: &Record, kind: u16, body: &[u8]| {
            let (k, payload) = encode(rec, None).unwrap();
            assert_eq!(k, kind);
            assert_eq!(payload, [&header[..], body].concat(), "{rec:?}");
            assert_eq!(decode(k, &payload, None).unwrap(), *rec);
        };
        check(
            &Record::SetQuota {
                subject: QuotaSubject::User(10),
                limits: None,
            },
            0x0141,
            &[0x81, 0, 0, 0, 0, 0, 0, 0, 10, 0],
        );
        let limits = some_limits().encode().unwrap();
        check(
            &Record::SetQuota {
                subject: QuotaSubject::User(10),
                limits: Some(some_limits()),
            },
            0x0141,
            &[&[0x81, 0, 0, 0, 0, 0, 0, 0, 10, 1][..], &limits].concat(),
        );
        let zero = DomainId::from_bytes([0; 16]);
        let format = FormatRecord::current_unencrypted(DS, zero).with_quota(true);
        check(
            &Record::SetQuotaAccounting { on: true, format },
            0x0140,
            &[&[1][..], &DS.to_bytes(), &format.stamp.encode(), &[0; 16]].concat(),
        );
        // CHARGED: the header of the wrapped record, its kind, the rows, its whole payload.
        let rec = charged_write();
        let Record::Charged { rows, inner } = &rec else {
            unreachable!()
        };
        let (inner_kind, inner_payload) = encode(inner, None).unwrap();
        let rows = encode_usage_rows(rows).unwrap();
        let (kind, payload) = encode(&rec, None).unwrap();
        assert_eq!(kind, 0x0142);
        let expected = [
            &inner_payload[..OUTER_HEADER_LEN],
            &inner_kind.to_be_bytes(),
            &u32::try_from(rows.len()).unwrap().to_be_bytes(),
            &rows,
            &inner_payload,
        ]
        .concat();
        assert_eq!(payload, expected);
    }

    #[test]
    fn quota_records_refuse_contradictions() {
        let refused = |rec: &Record| {
            assert_eq!(encode(rec, None).unwrap_err().kind(), ErrorKind::Corrupt);
            let (k, p) = encode_unchecked(rec, LSN, None).unwrap();
            assert!(decode(k, &p, None).is_err(), "{rec:?}");
        };
        let format = FormatRecord::current_unencrypted(DS, DOM);
        refused(&Record::SetQuotaAccounting { on: true, format });
        refused(&Record::SetQuotaAccounting {
            on: false,
            format: format.with_quota(true),
        });
        for subject in [QuotaSubject::User(0), QuotaSubject::Group(0)] {
            refused(&Record::SetQuota {
                subject,
                limits: Some(some_limits()),
            });
        }
        let rows = vec![(QuotaSubject::Dataset, Some(QuotaUsage::default()))];
        for inner in [
            Record::Alloc { limit: 1026 },
            charged_write(),
            Record::SetQuota {
                subject: QuotaSubject::Dataset,
                limits: None,
            },
            Record::SetQuotaAccounting { on: false, format },
        ] {
            refused(&Record::Charged {
                rows: rows.clone(),
                inner: Box::new(inner),
            });
        }

        // The outer header of a wrapped record is the header of the record inside.
        for encrypted in [false, true] {
            let crypto = encrypted.then(|| make_crypto(0x103));
            let (k, good) = encode(&charged_write(), crypto.as_ref()).unwrap();
            for at in [1, 2, OUTER_HEADER_LEN - 1] {
                let mut p = good.clone();
                p[at] ^= 1;
                assert!(decode(k, &p, crypto.as_ref()).is_err(), "byte {at}");
            }
        }
        // Sealed rows are bound to the dataset and cannot be changed.
        let crypto = make_crypto(0x104);
        let (k, mut p) = encode(&charged_write(), Some(&crypto)).unwrap();
        p[OUTER_HEADER_LEN + 2 + 4 + 30] ^= 1;
        let err = decode(k, &p, Some(&crypto)).unwrap_err();
        assert_eq!(err.kind(), ErrorKind::Corrupt);
    }

    fn with_acl(kind: CreateAclKind, child_inode: InodeRecord) -> Record {
        let is_dir = child_inode.file_type == FileType::Directory;
        Record::CreateWithAcl(CreateWithAcl {
            kind,
            entry: NewEntry {
                parent: id(1),
                name: b"inherits".to_vec(),
                child: id(9),
                child_inode,
                parent_inode: dir(1, 2, 1),
                cookie: 3,
            },
            acl: Acl::from_mode(0o644, is_dir),
        })
    }

    #[test]
    fn acl_records_refuse_contradictions() {
        let refused = |rec: &Record| {
            assert_eq!(encode(rec, None).unwrap_err().kind(), ErrorKind::Corrupt);
            let (k, p) = encode_unchecked(rec, LSN, None).unwrap();
            assert_eq!(decode(k, &p, None).unwrap_err().kind(), ErrorKind::Corrupt);
        };
        // The image mode is not the ACL's summary (PC-40).
        refused(&Record::SetAcl(SetAcl {
            id: id(2),
            inode: file(0, 1, 2),
            acl: Acl::from_mode(0o600, false),
        }));
        // The kind byte contradicts the image type.
        refused(&with_acl(CreateAclKind::Mkdir, file(0, 1, 1)));
        // An undefined kind byte.
        let (k, mut p) = encode(&with_acl(CreateAclKind::Create, file(0, 1, 1)), None).unwrap();
        p[OUTER_HEADER_LEN] = 5;
        assert_eq!(decode(k, &p, None).unwrap_err().kind(), ErrorKind::Corrupt);
        // An unknown SETATTR_ACL flag bit, just before the length-prefixed ACL.
        let acl = Acl::from_mode(0o644, false);
        let tail = acl.encode().unwrap().len() + 4;
        let (k, mut p) = encode(
            &Record::SetattrAcl(SetattrAcl {
                attrs: Setattr {
                    id: id(2),
                    inode: file(1, 1, 2),
                    size_changed: false,
                },
                acl,
            }),
            None,
        )
        .unwrap();
        let at = p.len() - tail - 1;
        p[at] = 2;
        assert_eq!(decode(k, &p, None).unwrap_err().kind(), ErrorKind::Corrupt);
    }

    #[test]
    fn every_final_inode_removal_deletes_the_acl() {
        let gone = |rec: &Record, ino: u64| {
            let fx = effects(rec);
            assert!(fx.engine.contains(&EngineEffect::DeleteInode(id(ino))));
            assert!(fx.engine.contains(&EngineEffect::DeleteAcl(id(ino))));
        };
        for rec in all_variants(false) {
            match &rec {
                Record::Rmdir(e) => gone(&rec, e.victim.get()),
                Record::Rename(_) => gone(&rec, 4),
                Record::Unlink(e) => {
                    let keep = effects(&rec);
                    assert!(!keep.engine.contains(&EngineEffect::DeleteAcl(e.victim)));
                    let last = Record::Unlink(Unlink {
                        survivor: None,
                        ..e.clone()
                    });
                    gone(&last, 2);
                }
                _ => {}
            }
        }
        gone(&Record::ReclaimOrphan { id: id(2) }, 2);
    }

    #[test]
    fn v3_golden_bytes_alloc_unencrypted() {
        let rec = Record::Alloc { limit: 1026 };
        let (kind, payload) = encode(&rec, None).unwrap();
        assert_eq!(kind, KIND_ALLOC);
        let mut expected = Vec::with_capacity(OUTER_HEADER_LEN + 8);
        expected.push(PAYLOAD_VERSION);
        expected.push(0);
        expected.extend_from_slice(&[0u8; 16]); // zero domain_id
        expected.extend_from_slice(&0u32.to_be_bytes()); // epoch 0
        expected.extend_from_slice(&1026u64.to_be_bytes());
        assert_eq!(payload, expected);
        assert_eq!(decode(kind, &payload, None).unwrap(), rec);
    }

    #[test]
    fn v3_round_trip_unencrypted_and_encrypted_all_variants() {
        for encrypted in [false, true] {
            let crypto = encrypted.then(|| make_crypto(0x101));
            for rec in all_variants(encrypted) {
                let (k, payload) = encode(&rec, crypto.as_ref()).unwrap();
                let (version, flags) = if encrypted {
                    (PAYLOAD_VERSION_ENCRYPTED, FLAG_ENCRYPTED)
                } else {
                    (PAYLOAD_VERSION, 0)
                };
                assert_eq!(payload[..2], [version, flags]);
                let decoded = decode(k, &payload, crypto.as_ref()).unwrap();
                assert_eq!(decoded, rec, "encrypted={encrypted} kind={k:#x}");
            }
        }
    }

    #[test]
    fn v3_refuses_old_versions_unknown_kinds_and_downgrade() {
        let crypto = make_crypto(7);
        for k in KIND_INIT..=KIND_LINK {
            for old_ver in [1u8, 2, 4] {
                let err = decode(k, &[old_ver, 0], None).unwrap_err();
                assert_eq!(err.kind(), ErrorKind::UnsupportedFormat);
            }
        }
        // Reserved kind ranges must return UnsupportedFormat; outside VFS range -> Corrupt.
        for k in [
            KIND_WP24A_START + 6,
            KIND_WP24B_START + 2,
            KIND_WP24C_START + 4,
            KIND_WP25A_START + 3,
            KIND_SNAPSHOT_SEAL + 1,
            KIND_WP25C_END,
            KIND_ERASE_PROGRESS + 1,
            KIND_WP25D_END,
            KIND_WP22_START + 2,
            KIND_CONTENTS_START,
            KIND_CONTENTS_END,
            KIND_RANGE_END,
        ] {
            assert_eq!(
                decode(k, &[PAYLOAD_VERSION, 0], None).unwrap_err().kind(),
                ErrorKind::UnsupportedFormat
            );
        }
        assert_eq!(
            decode(0x0200, &[PAYLOAD_VERSION, 0], None)
                .unwrap_err()
                .kind(),
            ErrorKind::Corrupt
        );

        // RemoteCommit (0x0170) round-trips in both unencrypted and encrypted datasets.
        let rc = Record::RemoteCommit(RemoteCommit {
            drained_lsn: Lsn::new(12),
            packs: vec![RemotePackMeta {
                pack_id: 7,
                pack_len: 512,
                pack_hash: [0x55; 32],
                etag: "\"etag-7\"".to_owned(),
                chunks: Vec::new(),
            }],
        });
        let (rk, rb) = encode(&rc, None).unwrap();
        assert_eq!(rk, KIND_REMOTE_COMMIT);
        assert_eq!(decode(rk, &rb, None).unwrap(), rc);
        let (erk, erb) = encode(&rc, Some(&crypto)).unwrap();
        assert_eq!(erk, KIND_REMOTE_COMMIT);
        assert_eq!(decode(erk, &erb, Some(&crypto)).unwrap(), rc);

        // RemoteGc (0x0171) round-trips in both unencrypted and encrypted datasets and rejects
        // empty, unsorted, duplicate, and overlapping pack ids.
        let rgc = Record::RemoteGc(RemoteGc {
            added_packs: vec![RemotePackMeta {
                pack_id: 9,
                pack_len: 256,
                pack_hash: [0x66; 32],
                etag: "\"etag-9\"".to_owned(),
                chunks: Vec::new(),
            }],
            removed_pack_ids: vec![2, 5],
        });
        let (gk, gb) = encode(&rgc, None).unwrap();
        assert_eq!(gk, KIND_REMOTE_GC);
        assert_eq!(decode(gk, &gb, None).unwrap(), rgc);
        let (egk, egb) = encode(&rgc, Some(&crypto)).unwrap();
        assert_eq!(egk, KIND_REMOTE_GC);
        assert_eq!(decode(egk, &egb, Some(&crypto)).unwrap(), rgc);
        for bad in [
            Record::RemoteGc(RemoteGc {
                added_packs: Vec::new(),
                removed_pack_ids: Vec::new(),
            }),
            Record::RemoteGc(RemoteGc {
                added_packs: Vec::new(),
                removed_pack_ids: vec![5, 2],
            }),
            Record::RemoteGc(RemoteGc {
                added_packs: Vec::new(),
                removed_pack_ids: vec![3, 3],
            }),
            Record::RemoteGc(RemoteGc {
                added_packs: vec![RemotePackMeta {
                    pack_id: 4,
                    pack_len: 64,
                    pack_hash: [0x11; 32],
                    etag: "e".to_owned(),
                    chunks: Vec::new(),
                }],
                removed_pack_ids: vec![4],
            }),
        ] {
            assert!(encode(&bad, None).is_err());
        }
        // Truncated and trailing bytes on RemoteGc must fail decode.
        assert!(decode(gk, &gb[..gb.len() - 1], None).is_err());
        let mut trailing = gb.clone();
        trailing.push(0xAA);
        assert!(decode(gk, &trailing, None).is_err());
        // Missing key for encrypted RemoteGc payload is refused.
        assert_eq!(
            decode(egk, &egb, None).unwrap_err().kind(),
            ErrorKind::InvalidConfig
        );

        // Downgrade / missing-key checks.
        let rec = Record::Alloc { limit: 100 };
        let (k, enc_payload) = encode(&rec, Some(&crypto)).unwrap();
        assert_eq!(
            decode(k, &enc_payload, None).unwrap_err().kind(),
            ErrorKind::InvalidConfig
        );
        let (k2, plain_payload) = encode(&rec, None).unwrap();
        assert_eq!(
            decode(k2, &plain_payload, Some(&crypto))
                .unwrap_err()
                .kind(),
            ErrorKind::Corrupt
        );
    }

    #[test]
    fn v3_encrypted_tamper_and_crc_covers_inode_id() {
        let crypto = make_crypto(0x99);
        let wr = Record::Write(Write {
            id: id(2),
            offset: 0,
            inode: file(12, 1, 2),
            data: b"canary-bytes".to_vec(),
        });
        let (k, payload) = encode(&wr, Some(&crypto)).unwrap();
        // Flip every byte across header, sealed meta, and NFCE envelope.
        for i in 0..payload.len() {
            let mut bad = payload.clone();
            bad[i] ^= 0x01;
            assert!(decode(k, &bad, Some(&crypto)).is_err(), "byte {i} accepted");
        }

        // Confirm journal record CRC32C covers encoded payload including inode IDs (§2.3 parity).
        let (wk, wp) = encode(&wr, None).unwrap();
        let mut frame = Vec::new();
        nerofs_journal::format::encode_record(
            nerofs_journal::format::SegmentTag::NONE,
            nerofs_core::id::Lsn::new(1),
            nerofs_core::id::Lsn::ZERO,
            wk,
            &wp,
            &mut frame,
        )
        .unwrap();
        // Flip a bit in the inode id field inside the journal payload (32B jrnl hdr + 22B v3 hdr).
        frame[32 + OUTER_HEADER_LEN + 7] ^= 0x01;
        assert!(matches!(
            nerofs_journal::format::decode_record(nerofs_journal::format::SegmentTag::NONE, &frame),
            nerofs_journal::format::Decoded::Invalid(_)
        ));
    }

    #[test]
    fn encrypted_records_open_only_at_their_lsn() {
        let crypto = make_crypto(0x31);
        let c = Some(&crypto);
        for rec in all_variants(true) {
            let (k, payload) = encode(&rec, c).unwrap();
            for other in [LSN.get() - 1, LSN.get() + 1, 0] {
                let err = super::decode(k, &payload, Lsn::new(other), c).unwrap_err();
                assert_eq!(err.kind(), ErrorKind::Corrupt, "kind {k:#x} at {other}");
            }
        }
        // Unencrypted payloads do not depend on the LSN.
        for rec in all_variants(false) {
            let (k, payload) = encode(&rec, None).unwrap();
            let moved = super::encode(&rec, Lsn::new(99), None).unwrap();
            assert_eq!(moved, (k, payload.clone()));
            assert_eq!(super::decode(k, &payload, Lsn::new(99), None).unwrap(), rec);
        }
    }

    #[test]
    fn encrypted_write_layout_and_binding() {
        let crypto = make_crypto(0x32);
        let c = Some(&crypto);
        let write = |ino, offset, data: &[u8]| {
            let rec = Record::Write(Write {
                id: id(ino),
                offset,
                inode: file(64, 1, 2),
                data: data.to_vec(),
            });
            encode(&rec, c).unwrap().1
        };
        let split = |p: &[u8]| {
            let len = u32::from_be_bytes(p[22..26].try_into().unwrap()) as usize;
            (p[..26 + len].to_vec(), p[26 + len..].to_vec())
        };
        let (meta, data) = split(&write(2, 0, b"same length"));
        // The documented layout: payload version 4, `NFMV` with kind, domain, epoch and LSN as the
        // key, and `inode id | offset | image | BLAKE3(envelope)` inside.
        assert_eq!(meta[..2], [4, 1]);
        let mut aad_key = Vec::new();
        aad_key.extend_from_slice(&KIND_WRITE.to_be_bytes());
        aad_key.extend_from_slice(&DOM.to_bytes());
        aad_key.extend_from_slice(&0u32.to_be_bytes());
        aad_key.extend_from_slice(&LSN.get().to_be_bytes());
        let plain = open_meta_value(crypto.dataset_subkeys(), DS, &aad_key, &meta[26..]).unwrap();
        assert_eq!(plain[..8], 2u64.to_be_bytes());
        assert_eq!(plain[8..16], 0u64.to_be_bytes());
        let address = nerofs_core::crypto::chunk_address(&data[4..]);
        assert_eq!(&plain[plain.len() - 32..], address.as_bytes());
        assert_eq!(plain.len(), 16 + 2 + file(64, 1, 2).encode().len() + 32);
        // At one LSN, only the data that was logged for this inode and offset is accepted.
        assert!(decode(KIND_WRITE, &[meta.clone(), data].concat(), c).is_ok());
        for other in [
            write(2, 0, b"SAME LENGTH"),
            write(3, 0, b"same length"),
            write(2, 8, b"same length"),
            write(2, 0, b"shorter"),
        ] {
            let mixed = [meta.clone(), split(&other).1].concat();
            let err = decode(KIND_WRITE, &mixed, c).unwrap_err();
            assert_eq!(err.kind(), ErrorKind::Corrupt);
        }
    }

    #[test]
    fn encrypted_payload_version_3_is_refused() {
        let crypto = make_crypto(0x33);
        for rec in all_variants(true) {
            let (k, mut payload) = encode(&rec, Some(&crypto)).unwrap();
            payload[0] = PAYLOAD_VERSION;
            let err = decode(k, &payload, Some(&crypto)).unwrap_err();
            assert_eq!(err.kind(), ErrorKind::UnsupportedFormat);
        }
    }

    /// The step of an erase record and, for ERASE, whether it removes an entry.
    fn step_of(rec: &Record) -> Option<(&EraseStep, Option<bool>)> {
        match rec {
            Record::EraseRequest(s) | Record::EraseCancel(s) | Record::EraseProgress(s) => {
                Some((s, None))
            }
            Record::Erase(s) => Some((&s.step, Some(s.entry.is_some()))),
            _ => None,
        }
    }

    /// The plain body of an encrypted record.
    fn body(crypto: &DatasetCrypto, kind: u16, payload: &[u8]) -> Vec<u8> {
        let outer = &payload[..OUTER_HEADER_LEN];
        let mut aad_key = kind.to_be_bytes().to_vec();
        aad_key.extend_from_slice(&outer[2..]);
        aad_key.extend_from_slice(&LSN.get().to_be_bytes());
        let sealed = &payload[OUTER_HEADER_LEN..];
        open_meta_value(crypto.dataset_subkeys(), DS, &aad_key, sealed).unwrap()
    }

    /// The payload of `kind` with `body` sealed under the zero domain.
    fn seal_body(crypto: &DatasetCrypto, kind: u16, body: &[u8]) -> Vec<u8> {
        let mut payload = vec![PAYLOAD_VERSION_ENCRYPTED, FLAG_ENCRYPTED];
        payload.extend_from_slice(&[0; 20]);
        let aad_key = meta_aad_key(kind, DomainId::ZERO, KeyEpoch::INITIAL, LSN);
        let sealed = crypto
            .with_rng(|rng| seal_meta_value(crypto.dataset_subkeys(), DS, &aad_key, body, rng))
            .unwrap();
        payload.extend_from_slice(&sealed);
        payload
    }

    #[test]
    fn erase_records_golden_bytes() {
        let crypto = make_crypto(0x34);
        let sized = |bytes: Vec<u8>| {
            let mut out = u32::try_from(bytes.len()).unwrap().to_be_bytes().to_vec();
            out.extend_from_slice(&bytes);
            out
        };
        let e = set_domain();
        let (kind, payload) = encode(&Record::SetDomain(e.clone()), Some(&crypto)).unwrap();
        assert_eq!(kind, 0x0160);
        assert_eq!(payload[2..22], [0; 20], "zero domain, epoch 0");
        let image = e.inode.encode();
        let mut expected = 3u64.to_be_bytes().to_vec();
        expected.extend_from_slice(&u16::try_from(image.len()).unwrap().to_be_bytes());
        expected.extend_from_slice(&image);
        // version, Directory, Active, reserved, epoch, parent domain, created at LSN 7, not erased.
        expected.extend_from_slice(&[1, 2, 1, 0, 0, 0, 0, 0]);
        expected.extend_from_slice(&[0x44; 16]);
        expected.extend_from_slice(&[0, 0, 0, 0, 0, 0, 0, 7, 0, 0, 0, 0, 0, 0, 0, 0]);
        assert_eq!(body(&crypto, kind, &payload), expected);

        let kinds = [0x0161, 0x0162, 0x0163, 0x0163, 0x0164, 0x0164];
        for (rec, expected_kind) in erase_variants()[1..].iter().zip(kinds) {
            let (step, tail) = step_of(rec).unwrap();
            let (kind, payload) = encode(rec, Some(&crypto)).unwrap();
            assert_eq!(kind, expected_kind);
            let mut expected = sized(step.job.encode().unwrap());
            for row in &step.rows {
                expected.extend_from_slice(&row.encode());
            }
            expected.extend(tail.map(u8::from));
            let plain = body(&crypto, kind, &payload);
            if tail == Some(true) {
                // The entry follows as in RMDIR; its name needs the key of the parent domain.
                assert_eq!(payload[2..18], DOM.to_bytes());
                assert!(plain.starts_with(&expected) && plain.len() > expected.len());
                assert!(!plain.windows(6).any(|w| w == b"secret"));
            } else {
                assert_eq!(payload[2..18], [0; 16]);
                assert_eq!(plain, expected);
            }
        }
    }

    #[test]
    fn erase_records_need_an_encrypted_dataset() {
        let crypto = make_crypto(0x35);
        for rec in erase_variants() {
            let err = encode(&rec, None).unwrap_err();
            assert_eq!(err.kind(), ErrorKind::InvalidConfig);
            let (kind, payload) = encode(&rec, Some(&crypto)).unwrap();
            let mut plain = vec![PAYLOAD_VERSION, 0];
            plain.extend_from_slice(&payload[2..OUTER_HEADER_LEN]);
            plain.extend_from_slice(&body(&crypto, kind, &payload));
            let err = decode(kind, &plain, None).unwrap_err();
            assert_eq!(err.kind(), ErrorKind::Corrupt);
        }
    }

    #[test]
    fn erase_records_refuse_what_contradicts_the_job() {
        let crypto = make_crypto(0x36);
        let refused = |rec: Record, what: &str| {
            let err = encode(&rec, Some(&crypto)).unwrap_err();
            assert_eq!(err.kind(), ErrorKind::Corrupt, "{what}");
            let (kind, payload) = encode_unchecked(&rec, LSN, Some(&crypto)).unwrap();
            let err = decode(kind, &payload, Some(&crypto)).unwrap_err();
            assert_eq!(err.kind(), ErrorKind::Corrupt, "{what}");
        };
        type Edit<T> = (&'static str, fn(&mut T));
        let edits: [Edit<SetDomain>; 9] = [
            ("the dataset root", |e| e.dir = InodeId::ROOT),
            ("entries", |e| e.inode.size = 1),
            ("subdirectories", |e| e.inode.nlink = 3),
            ("a file domain", |e| e.row.kind = DomainKind::File),
            ("a sealed domain", |e| e.row.state = DomainState::Sealed),
            ("an erased domain", |e| e.row.erase_lsn = LSN),
            ("another epoch", |e| e.row.key_epoch = KeyEpoch::new(1)),
            ("no parent domain", |e| e.row.parent_domain = None),
            ("its own parent", |e| e.row.parent_domain = Some(SECRET)),
        ];
        for (what, edit) in edits {
            let mut e = set_domain();
            edit(&mut e);
            refused(Record::SetDomain(e), what);
        }
        let mut file_image = set_domain();
        file_image.inode = InodeRecord {
            domain_id: SECRET,
            ..file(0, 2, 1)
        };
        refused(Record::SetDomain(file_image), "a file");

        for s in erase_variants()
            .iter()
            .filter_map(|r| step_of(r).map(|(s, _)| s))
        {
            let seal = |step| Record::Erase(EraseSeal { step, entry: None });
            let state = s.job.state;
            if state != EraseState::Requested {
                refused(Record::EraseRequest(s.clone()), "request");
            }
            if state != EraseState::Cancelled {
                refused(Record::EraseCancel(s.clone()), "cancel");
            }
            if state != EraseState::Sealed {
                refused(seal(s.clone()), "seal");
            }
            if state < EraseState::KeysDeleted {
                refused(Record::EraseProgress(s.clone()), "progress");
            }
        }
        let edits: [Edit<EraseStep>; 3] = [
            ("a missing row", |s| s.rows.truncate(1)),
            ("a live domain", |s| s.rows[0].state = DomainState::Active),
            ("another seal", |s| s.rows[1].erase_lsn = Lsn::new(8)),
        ];
        for (what, edit) in edits {
            let mut e = erase_seal(false);
            edit(&mut e.step);
            refused(Record::Erase(e), what);
        }
        let mut inside = erase_seal(true);
        crypto
            .register_domain(
                SECRET,
                KeyEpoch::INITIAL,
                &DomainKey::random(&mut SeededRng::new(1)).unwrap(),
            )
            .unwrap();
        inside.entry.as_mut().unwrap().parent_inode.domain_id = SECRET;
        refused(Record::Erase(inside), "an entry inside the erased domain");
    }

    /// The bodies are sealed, so random damage of a payload never reaches this parser.
    #[test]
    fn erase_record_bodies_never_panic() {
        let crypto = make_crypto(0x37);
        let mut rng = SeededRng::new(0x25D);
        let mut accepted = 0u32;
        for rec in erase_variants() {
            let (kind, payload) = encode(&rec, Some(&crypto)).unwrap();
            let plain = body(&crypto, kind, &payload);
            for cut in 0..plain.len() {
                let sealed = seal_body(&crypto, kind, &plain[..cut]);
                assert!(
                    decode(kind, &sealed, Some(&crypto)).is_err(),
                    "cut at {cut}"
                );
            }
            for _ in 0..2_000 {
                let mut bad = plain.clone();
                let at = (rng.next_u64().unwrap() as usize) % bad.len();
                bad[at] ^= (rng.next_u64().unwrap() as u8).max(1);
                let sealed = seal_body(&crypto, kind, &bad);
                if let Ok(rec) = decode(kind, &sealed, Some(&crypto)) {
                    // Whatever is accepted has one encoding: the one that was read.
                    let (_, again) = encode(&rec, Some(&crypto)).unwrap();
                    if !matches!(&rec, Record::Erase(e) if e.entry.is_some()) {
                        assert_eq!(body(&crypto, kind, &again), bad);
                    }
                    accepted += 1;
                }
            }
        }
        assert!(accepted > 0, "some edits only change a time or an id");
    }

    #[test]
    fn erase_record_effects() {
        let fx = effects(&Record::SetDomain(set_domain()));
        assert_eq!(
            fx.engine,
            [
                EngineEffect::PutDomain(SECRET, set_domain().row.encode().to_vec()),
                EngineEffect::PutDomainRoot(SECRET, DomainRoot { inode: id(3) }),
                EngineEffect::PutInode(id(3), set_domain().inode.encode()),
            ]
        );
        assert!(fx.data.is_empty());

        let seal = erase_seal(true);
        let row = |i: usize| seal.step.rows[i].encode().to_vec();
        let fx = effects(&Record::Erase(seal.clone()));
        let entry = seal.entry.clone().unwrap();
        assert_eq!(
            fx.engine,
            [
                EngineEffect::PutEraseJob(Box::new(seal.step.job.clone())),
                EngineEffect::PutDomain(INNER, row(0)),
                EngineEffect::PutDomain(SECRET, row(1)),
                EngineEffect::DeleteDirent {
                    parent: id(1),
                    parent_domain: DOM,
                    parent_key_epoch: KeyEpoch::INITIAL,
                    name: b"secret".to_vec(),
                    cookie: 4,
                },
                EngineEffect::PutInode(id(1), entry.parent_inode.encode()),
            ]
        );
        assert!(fx.data.is_empty(), "the data goes with the purge");
    }

    #[test]
    fn v3_cross_domain_rename_round_trip_and_outer_header_consistency() {
        let mut rng = SeededRng::new(0xC055_D0AA);
        let dk = DatasetKey::random(&mut rng).unwrap();
        let dom1_k = DomainKey::random(&mut rng).unwrap();
        let dom2_k = DomainKey::random(&mut rng).unwrap();
        let dom2 = DomainId::from_bytes([0x88; 16]);
        let crypto = DatasetCrypto::new_single_domain(
            DS,
            DOM,
            &dk,
            &dom1_k,
            Box::new(SeededRng::new(0x777)),
        )
        .unwrap();
        crypto
            .register_domain(dom2, KeyEpoch::INITIAL, &dom2_k)
            .unwrap();

        let mut dst_dir_inode = dir(1, 5, 1);
        dst_dir_inode.domain_id = dom2;
        let rec = Record::Rename(Rename {
            src_dir: id(1),
            src_name: b"from-dom1.txt".to_vec(),
            src_cookie: 3,
            dst_dir: id(20),
            dst_name: b"into-dom2.txt".to_vec(),
            dst_cookie: 6,
            moved: id(2),
            moved_inode: file(5, 1, 4),
            src_dir_inode: dir(2, 8, 1),
            dst_dir_inode: Some(dst_dir_inode),
            replaced: None,
            entry_type: FileType::Regular,
        });
        let (k, enc) = encode(&rec, Some(&crypto)).unwrap();
        assert_eq!(decode(k, &enc, Some(&crypto)).unwrap(), rec);

        // Unencrypted Alloc with non-zero domain_id in outer header must be refused (I-2).
        let (ak, mut alloc_bytes) = encode(&Record::Alloc { limit: 64 }, None).unwrap();
        alloc_bytes[2] = 0xAA;
        assert_eq!(
            decode(ak, &alloc_bytes, None).unwrap_err().kind(),
            ErrorKind::Corrupt
        );
    }

    #[test]
    fn v3_decoder_never_panics_on_arbitrary_bytes() {
        let crypto = make_crypto(0xABCD);
        let mut rng = SeededRng::new(0xDEAD_BEEF);
        let seeds: Vec<(u16, Vec<u8>)> = all_variants(false)
            .into_iter()
            .map(|r| encode(&r, None).unwrap())
            .chain(
                all_variants(true)
                    .into_iter()
                    .map(|r| encode(&r, Some(&crypto)).unwrap()),
            )
            .collect();
        for round in 0..10_000u32 {
            let (k, mut buf) = if round % 2 == 0 {
                seeds[(round / 2) as usize % seeds.len()].clone()
            } else {
                let len = (rng.next_u64().unwrap() % 180) as usize;
                let mut b = vec![0u8; len];
                rng.fill_bytes(&mut b).unwrap();
                (KIND_CREATE + (round % 10) as u16, b)
            };
            if !buf.is_empty() && round % 4 == 0 {
                let idx = (rng.next_u64().unwrap() as usize) % buf.len();
                buf[idx] ^= 0x55;
            }
            let _ = decode(k, &buf, None);
            let _ = decode(k, &buf, Some(&crypto));
        }
    }
}
