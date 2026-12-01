// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Mohamed-DN and NeroFS contributors
// Additional permission under AGPL-3.0 section 7: NeroFS Plugin Exception 1.0 (LICENSE-EXCEPTION.md)

//! VFS journal records (`WP-1.5.md` §3): payload codec and the mapping from a record to its
//! engine and data effects.
//!
//! A payload is a `u8` payload version (1) followed by big-endian fields. Primitives: `id` = `u64`
//! (non-zero); `name` = `u8` length (1..=255) + bytes, without NUL or `/`, and not `.` or `..`;
//! `inode` = `u16` length (exactly 99 in v1) + an inode record decoded with
//! [`InodeRecord::decode`]; `bytes` = `u32` length + bytes.
//!
//! Every record carries post-images, so applying it is a blind put/delete (R-1.5-2). The decoder
//! accepts exactly what the encoder emits: any accepted payload re-encodes to the same bytes.
//!
//! Kinds `0x0100..=0x01FF` belong to the VFS. An unknown kind in that range is
//! [`ErrorKind::UnsupportedFormat`] (refuse to open); a kind outside it is [`ErrorKind::Corrupt`].
//! Every length is checked against the remaining input before anything is allocated.
//!
//! # Who checks what (R-1.5-21)
//!
//! **Decode owns every structural check that needs no current state**: field syntax, inode
//! records, the type of each inode image (CREATE child regular, MKDIR child directory, every
//! parent and directory image a directory, the RENAME `entry_type` equal to the moved inode's
//! type, WRITE and size-changing SETATTR on a regular file, a WRITE image large enough for the
//! bytes), the same-directory flag (1 if and only if `src_dir == dst_dir`), id relations (a new
//! or removed inode is never its parent or the root; a renamed or replaced inode is never the
//! root, a directory of the rename, or each other; a rename onto its own name), reservation
//! limits of at least 2, the INIT schema stamp, and the names `.` and `..`.
//!
//! **The applier owns every check that needs current state** (R-1.5-12): that a parent exists,
//! that a dirent is absent or present as the record says, parent links, and that an ALLOC limit
//! never moves backwards.
//!
//! UNLINK deletes the victim inode outright because `nlink` is always 1 in Phase 1. Hard links
//! (Phase 2) need a victim post-image in the record.

use nerofs_core::id::InodeId;
use nerofs_core::{Error, ErrorKind, Result};
use nerofs_metadata::schema::{
    FORMAT_RECORD_LEN, FileType, FormatRecord, INODE_RECORD_LEN, InodeRecord, SCHEMA_FORMAT,
};

/// Payload version written and accepted by this codec.
pub const PAYLOAD_VERSION: u8 = 1;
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
/// File removal.
pub const KIND_UNLINK: u16 = 0x0105;
/// Directory removal.
pub const KIND_RMDIR: u16 = 0x0106;
/// Rename, within or across directories.
pub const KIND_RENAME: u16 = 0x0107;
/// Attribute change.
pub const KIND_SETATTR: u16 = 0x0108;
/// Data write.
pub const KIND_WRITE: u16 = 0x0109;

/// Largest data length of one `read` or `write` call (8 MiB).
pub const MAX_IO: usize = 8 * 1024 * 1024;
/// Largest file size and largest `offset + len` of a write: 2^63 - 1.
pub const MAX_FILE_SIZE: u64 = u64::MAX >> 1;

const NAME_MAX: usize = 255;
/// The `u16` length written before every inode image.
const INODE_LEN_PREFIX: [u8; 2] = (INODE_RECORD_LEN as u16).to_be_bytes();
const _: () = assert!(INODE_RECORD_LEN <= u16::MAX as usize);
const SETATTR_SIZE_BIT: u8 = 1;

/// CREATE and MKDIR payload: a new child entry plus the post-images of the child and the parent.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NewEntry {
    /// Parent directory.
    pub parent: InodeId,
    /// Entry name (1..=255 bytes, no NUL or `/`, not `.` or `..`).
    pub name: Vec<u8>,
    /// The new inode (never the parent or the root).
    pub child: InodeId,
    /// Inode record of the child (regular for CREATE, directory for MKDIR).
    pub child_inode: InodeRecord,
    /// Inode record of the parent after the change (a directory).
    pub parent_inode: InodeRecord,
}

/// UNLINK and RMDIR payload: a removed entry plus the post-image of the parent.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Removal {
    /// Parent directory.
    pub parent: InodeId,
    /// Entry name (1..=255 bytes, no NUL or `/`, not `.` or `..`).
    pub name: Vec<u8>,
    /// The removed inode (never the parent or the root).
    pub victim: InodeId,
    /// Inode record of the parent after the change (a directory).
    pub parent_inode: InodeRecord,
}

/// RENAME payload (one record, atomic, PC-6).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Rename {
    /// Source directory.
    pub src_dir: InodeId,
    /// Source name.
    pub src_name: Vec<u8>,
    /// Destination directory.
    pub dst_dir: InodeId,
    /// Destination name.
    pub dst_name: Vec<u8>,
    /// The moved inode.
    pub moved: InodeId,
    /// Inode record of the moved inode after the change.
    pub moved_inode: InodeRecord,
    /// Inode record of the source directory after the change.
    pub src_dir_inode: InodeRecord,
    /// Inode record of the destination directory after the change; `None` exactly when the
    /// source and destination directory are the same (wire flag 1), `Some` otherwise (flag 0).
    pub dst_dir_inode: Option<InodeRecord>,
    /// The inode replaced at the destination, if any (wire 0 = none).
    pub replaced: Option<InodeId>,
    /// Type of the moved entry, equal to the type of `moved_inode`. A rename only replaces an
    /// entry of the same type, so this is also the type of `replaced`.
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
    /// The bytes (at most [`MAX_IO`]; `offset + len` at most [`MAX_FILE_SIZE`]).
    pub data: Vec<u8>,
}

/// A decoded VFS journal record.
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
    /// Remove a file.
    Unlink(Removal),
    /// Remove a directory.
    Rmdir(Removal),
    /// Rename.
    Rename(Rename),
    /// Change attributes.
    Setattr(Setattr),
    /// Write data.
    Write(Write),
}

/// One blind write to the metadata engine (schema v1 keys, `WP-1.5.md` §2).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum EngineEffect {
    /// Put key `F`: schema stamp (26) followed by the dataset id (16).
    PutFormat(Vec<u8>),
    /// Put key `N`: inode-id reservation limit.
    PutAllocLimit(u64),
    /// Put key `K`: data-synced LSN.
    PutCheckpoint(u64),
    /// Put key `I` + id: an encoded inode record (99 bytes).
    PutInode(InodeId, Vec<u8>),
    /// Delete key `I` + id.
    DeleteInode(InodeId),
    /// Put key `D` + parent + name.
    PutDirent {
        /// Parent directory.
        parent: InodeId,
        /// Entry name.
        name: Vec<u8>,
        /// Child inode.
        child: InodeId,
        /// Dirent type byte (1 regular, 2 directory).
        file_type: u8,
    },
    /// Delete key `D` + parent + name.
    DeleteDirent {
        /// Parent directory.
        parent: InodeId,
        /// Entry name.
        name: Vec<u8>,
    },
}

/// One idempotent operation on the native data plane (`WP-1.5.md` §3.3).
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

    fn inode(&mut self) -> Result<InodeRecord> {
        let len = usize::from(self.u16()?);
        check(
            len == INODE_RECORD_LEN,
            "VFS record inode image is not 99 bytes",
        )?;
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

/// Decodes the payload of a VFS record.
///
/// # Errors
///
/// [`ErrorKind::UnsupportedFormat`] for an unknown kind inside `0x0100..=0x01FF`, a payload
/// version other than 1, or an INIT schema stamp this binary does not support (newer version or
/// unknown incompatible bit). [`ErrorKind::Corrupt`] for everything else that is wrong: a kind
/// outside that range, truncation, trailing bytes, id 0, an invalid name, an invalid or
/// wrongly typed inode image, an oversized write, a size or offset + length above
/// [`MAX_FILE_SIZE`], a bad RENAME flag, a same-directory flag that contradicts the ids, an
/// impossible id relation, a limit below 2, or a non-zero reserved SETATTR flag bit.
pub fn decode(kind: u16, payload: &[u8]) -> Result<Record> {
    if !(KIND_RANGE_START..=KIND_RANGE_END).contains(&kind) {
        return Err(corrupt("record kind is not a VFS kind"));
    }
    if !(KIND_INIT..=KIND_WRITE).contains(&kind) {
        return Err(Error::new(
            ErrorKind::UnsupportedFormat,
            "unknown VFS record kind",
        ));
    }
    let mut r = Reader { buf: payload };
    if r.u8()? != PAYLOAD_VERSION {
        return Err(Error::new(
            ErrorKind::UnsupportedFormat,
            "unsupported VFS record payload version",
        ));
    }
    let record = match kind {
        KIND_INIT => Record::Init {
            format: decode_format(&mut r)?,
            root_inode: r.inode()?,
            limit: r.u64()?,
        },
        KIND_ALLOC => Record::Alloc { limit: r.u64()? },
        KIND_CREATE => Record::Create(decode_new_entry(&mut r)?),
        KIND_MKDIR => Record::Mkdir(decode_new_entry(&mut r)?),
        KIND_UNLINK => Record::Unlink(decode_removal(&mut r)?),
        KIND_RMDIR => Record::Rmdir(decode_removal(&mut r)?),
        KIND_RENAME => Record::Rename(decode_rename(&mut r)?),
        KIND_SETATTR => Record::Setattr(decode_setattr(&mut r)?),
        _ => Record::Write(decode_write(&mut r)?),
    };
    r.finish()?;
    validate(&record)?;
    Ok(record)
}

/// INIT carries the dataset id (16 bytes) then the schema stamp (26 bytes); the stamp is checked
/// against [`SCHEMA_FORMAT`] (a newer or unknown incompatible stamp is `UnsupportedFormat`).
fn decode_format(r: &mut Reader<'_>) -> Result<FormatRecord> {
    let dataset = r.array::<16>()?;
    let stamp = r.array::<{ FORMAT_RECORD_LEN - 16 }>()?;
    FormatRecord::decode(&cat_format(&stamp, &dataset))
}

fn cat_format(stamp: &[u8], dataset: &[u8]) -> Vec<u8> {
    [stamp, dataset].concat()
}

fn decode_new_entry(r: &mut Reader<'_>) -> Result<NewEntry> {
    Ok(NewEntry {
        parent: r.id()?,
        name: r.name()?,
        child: r.id()?,
        child_inode: r.inode()?,
        parent_inode: r.inode()?,
    })
}

fn decode_removal(r: &mut Reader<'_>) -> Result<Removal> {
    Ok(Removal {
        parent: r.id()?,
        name: r.name()?,
        victim: r.id()?,
        parent_inode: r.inode()?,
    })
}

fn decode_rename(r: &mut Reader<'_>) -> Result<Rename> {
    let src_dir = r.id()?;
    let src_name = r.name()?;
    let dst_dir = r.id()?;
    let dst_name = r.name()?;
    let moved = r.id()?;
    let moved_inode = r.inode()?;
    let src_dir_inode = r.inode()?;
    let dst_dir_inode = match r.u8()? {
        1 => None,
        0 => Some(r.inode()?),
        _ => return Err(corrupt("RENAME same-directory flag is not 0 or 1")),
    };
    let replaced = InodeId::new(r.u64()?);
    let entry_type = FileType::from_u8(r.u8()?)?;
    Ok(Rename {
        src_dir,
        src_name,
        dst_dir,
        dst_name,
        moved,
        moved_inode,
        src_dir_inode,
        dst_dir_inode,
        replaced,
        entry_type,
    })
}

fn decode_setattr(r: &mut Reader<'_>) -> Result<Setattr> {
    let id = r.id()?;
    let inode = r.inode()?;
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

fn decode_write(r: &mut Reader<'_>) -> Result<Write> {
    let id = r.id()?;
    let offset = r.u64()?;
    let inode = r.inode()?;
    let len = usize::try_from(r.u32()?).map_err(|_| corrupt("WRITE data is too large"))?;
    check(len <= MAX_IO, "WRITE data exceeds MAX_IO")?;
    let data = r.take(len)?.to_vec();
    Ok(Write {
        id,
        offset,
        inode,
        data,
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
            check(*limit >= 2, "INIT limit is below 2")?;
            check(
                root_inode.file_type == FileType::Directory,
                "INIT root image is not a directory",
            )
        }
        Record::Alloc { limit } => check(*limit >= 2, "ALLOC limit is below 2"),
        Record::Create(e) => validate_new_entry(e, FileType::Regular),
        Record::Mkdir(e) => validate_new_entry(e, FileType::Directory),
        Record::Unlink(e) | Record::Rmdir(e) => validate_removal(e),
        Record::Rename(e) => validate_rename(e),
        Record::Setattr(e) => {
            if e.size_changed {
                check(
                    e.inode.file_type == FileType::Regular,
                    "SETATTR changes the size of a directory",
                )?;
                check(
                    e.inode.size <= MAX_FILE_SIZE,
                    "SETATTR size exceeds the maximum file size",
                )?;
            }
            check_file_parent(&e.inode)
        }
        Record::Write(e) => {
            check(e.data.len() <= MAX_IO, "WRITE data exceeds MAX_IO")?;
            check(
                e.inode.file_type == FileType::Regular,
                "WRITE image is not a regular file",
            )?;
            check_file_parent(&e.inode)?;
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

/// A regular file's image has no parent link (stored as 0 in v1; hard links come in Phase 2).
fn check_file_parent(inode: &InodeRecord) -> Result<()> {
    check(
        inode.file_type != FileType::Regular || inode.parent.is_none(),
        "regular file image holds a parent link",
    )
}

fn validate_new_entry(e: &NewEntry, child_type: FileType) -> Result<()> {
    check_name(&e.name)?;
    check(
        e.child_inode.size == 0,
        "new inode image has a non-zero size",
    )?;
    match child_type {
        FileType::Regular => check_file_parent(&e.child_inode)?,
        FileType::Directory => {
            check(
                e.child_inode.nlink == 2,
                "new directory image nlink is not 2",
            )?;
            check(
                e.child_inode.parent == Some(e.parent),
                "new directory image does not name its parent",
            )?;
        }
    }
    check(
        e.child != e.parent && e.child != InodeId::ROOT,
        "new inode is its own parent or the root",
    )?;
    check(
        e.child_inode.file_type == child_type,
        "new inode image has the wrong type",
    )?;
    check(
        e.parent_inode.file_type == FileType::Directory,
        "parent image is not a directory",
    )
}

fn validate_removal(e: &Removal) -> Result<()> {
    check_name(&e.name)?;
    check(
        e.victim != e.parent && e.victim != InodeId::ROOT,
        "removed inode is its own parent or the root",
    )?;
    check(
        e.parent_inode.file_type == FileType::Directory,
        "parent image is not a directory",
    )
}

fn validate_rename(e: &Rename) -> Result<()> {
    check_name(&e.src_name)?;
    check_name(&e.dst_name)?;
    check(
        e.moved_inode.file_type == e.entry_type,
        "RENAME entry type differs from the moved inode image",
    )?;
    match e.entry_type {
        FileType::Regular => check_file_parent(&e.moved_inode)?,
        // For a move within one directory `dst_dir` is also the source directory.
        FileType::Directory => check(
            e.moved_inode.parent == Some(e.dst_dir),
            "moved directory image does not name its new parent",
        )?,
    }
    check(
        e.src_dir_inode.file_type == FileType::Directory,
        "source directory image is not a directory",
    )?;
    let same_dir = e.src_dir == e.dst_dir;
    check(
        same_dir == e.dst_dir_inode.is_none(),
        "RENAME same-directory flag contradicts the directory ids",
    )?;
    if let Some(dst) = &e.dst_dir_inode {
        check(
            dst.file_type == FileType::Directory,
            "destination directory image is not a directory",
        )?;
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
    if let Some(replaced) = e.replaced {
        check(
            replaced != e.moved && !special(replaced),
            "RENAME replaces itself, the root or one of its directories",
        )?;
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

fn put_inode(out: &mut Vec<u8>, inode: &InodeRecord) {
    out.extend_from_slice(&INODE_LEN_PREFIX);
    out.extend_from_slice(&inode.encode());
}

/// Encodes a record as `(kind, payload)`; the payload starts with the payload version.
///
/// # Errors
///
/// The records [`decode`] refuses are refused here with the same error kind
/// ([`ErrorKind::Corrupt`], or [`ErrorKind::UnsupportedFormat`] for an INIT stamp), so what
/// `encode` emits always decodes.
pub fn encode(record: &Record) -> Result<(u16, Vec<u8>)> {
    validate(record)?;
    encode_unchecked(record)
}

/// The wire form without the structural checks; fails only for lengths the wire cannot hold.
/// Tests use it to build payloads that [`decode`] must refuse.
fn encode_unchecked(record: &Record) -> Result<(u16, Vec<u8>)> {
    let mut out = vec![PAYLOAD_VERSION];
    let kind = match record {
        Record::Init {
            format,
            root_inode,
            limit,
        } => {
            out.extend_from_slice(&format.dataset.to_bytes());
            out.extend_from_slice(&format.stamp.encode());
            put_inode(&mut out, root_inode);
            out.extend_from_slice(&limit.to_be_bytes());
            KIND_INIT
        }
        Record::Alloc { limit } => {
            out.extend_from_slice(&limit.to_be_bytes());
            KIND_ALLOC
        }
        Record::Create(e) => {
            encode_new_entry(&mut out, e)?;
            KIND_CREATE
        }
        Record::Mkdir(e) => {
            encode_new_entry(&mut out, e)?;
            KIND_MKDIR
        }
        Record::Unlink(e) => {
            encode_removal(&mut out, e)?;
            KIND_UNLINK
        }
        Record::Rmdir(e) => {
            encode_removal(&mut out, e)?;
            KIND_RMDIR
        }
        Record::Rename(e) => {
            encode_rename(&mut out, e)?;
            KIND_RENAME
        }
        Record::Setattr(e) => {
            put_id(&mut out, e.id);
            put_inode(&mut out, &e.inode);
            out.push(if e.size_changed { SETATTR_SIZE_BIT } else { 0 });
            KIND_SETATTR
        }
        Record::Write(e) => {
            let len =
                u32::try_from(e.data.len()).map_err(|_| corrupt("WRITE data is too large"))?;
            put_id(&mut out, e.id);
            out.extend_from_slice(&e.offset.to_be_bytes());
            put_inode(&mut out, &e.inode);
            out.extend_from_slice(&len.to_be_bytes());
            out.extend_from_slice(&e.data);
            KIND_WRITE
        }
    };
    Ok((kind, out))
}

fn encode_new_entry(out: &mut Vec<u8>, e: &NewEntry) -> Result<()> {
    put_id(out, e.parent);
    put_name(out, &e.name)?;
    put_id(out, e.child);
    put_inode(out, &e.child_inode);
    put_inode(out, &e.parent_inode);
    Ok(())
}

fn encode_removal(out: &mut Vec<u8>, e: &Removal) -> Result<()> {
    put_id(out, e.parent);
    put_name(out, &e.name)?;
    put_id(out, e.victim);
    put_inode(out, &e.parent_inode);
    Ok(())
}

fn encode_rename(out: &mut Vec<u8>, e: &Rename) -> Result<()> {
    put_id(out, e.src_dir);
    put_name(out, &e.src_name)?;
    put_id(out, e.dst_dir);
    put_name(out, &e.dst_name)?;
    put_id(out, e.moved);
    put_inode(out, &e.moved_inode);
    put_inode(out, &e.src_dir_inode);
    match &e.dst_dir_inode {
        None => out.push(1),
        Some(inode) => {
            out.push(0);
            put_inode(out, inode);
        }
    }
    out.extend_from_slice(&e.replaced.map_or(0, InodeId::get).to_be_bytes());
    out.push(e.entry_type.as_u8());
    Ok(())
}

/// Maps a record to its engine and data effects (`WP-1.5.md` §3.2), in application order.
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
            put_inode_effect(&mut fx, InodeId::ROOT, root_inode);
            fx.engine.push(EngineEffect::PutAllocLimit(*limit));
            fx.engine.push(EngineEffect::PutCheckpoint(0));
        }
        Record::Alloc { limit } => fx.engine.push(EngineEffect::PutAllocLimit(*limit)),
        Record::Create(e) => {
            new_entry_effects(&mut fx, e, FileType::Regular);
            fx.data.push(DataEffect::CreateEmpty(e.child));
        }
        Record::Mkdir(e) => new_entry_effects(&mut fx, e, FileType::Directory),
        Record::Unlink(e) => {
            removal_effects(&mut fx, e);
            fx.data.push(DataEffect::Remove(e.victim));
        }
        Record::Rmdir(e) => removal_effects(&mut fx, e),
        Record::Rename(e) => rename_effects(&mut fx, e),
        Record::Setattr(e) => {
            put_inode_effect(&mut fx, e.id, &e.inode);
            if e.size_changed {
                fx.data.push(DataEffect::Truncate(e.id, e.inode.size));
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

fn put_inode_effect(fx: &mut Effects, id: InodeId, inode: &InodeRecord) {
    fx.engine
        .push(EngineEffect::PutInode(id, inode.encode().to_vec()));
}

fn new_entry_effects(fx: &mut Effects, e: &NewEntry, file_type: FileType) {
    put_inode_effect(fx, e.child, &e.child_inode);
    fx.engine.push(EngineEffect::PutDirent {
        parent: e.parent,
        name: e.name.clone(),
        child: e.child,
        file_type: file_type.as_u8(),
    });
    put_inode_effect(fx, e.parent, &e.parent_inode);
}

fn removal_effects(fx: &mut Effects, e: &Removal) {
    fx.engine.push(EngineEffect::DeleteDirent {
        parent: e.parent,
        name: e.name.clone(),
    });
    fx.engine.push(EngineEffect::DeleteInode(e.victim));
    put_inode_effect(fx, e.parent, &e.parent_inode);
}

fn rename_effects(fx: &mut Effects, e: &Rename) {
    fx.engine.push(EngineEffect::DeleteDirent {
        parent: e.src_dir,
        name: e.src_name.clone(),
    });
    fx.engine.push(EngineEffect::PutDirent {
        parent: e.dst_dir,
        name: e.dst_name.clone(),
        child: e.moved,
        file_type: e.entry_type.as_u8(),
    });
    put_inode_effect(fx, e.moved, &e.moved_inode);
    put_inode_effect(fx, e.src_dir, &e.src_dir_inode);
    if let Some(inode) = &e.dst_dir_inode {
        put_inode_effect(fx, e.dst_dir, inode);
    }
    if let Some(replaced) = e.replaced {
        fx.engine.push(EngineEffect::DeleteInode(replaced));
        if e.entry_type == FileType::Regular {
            fx.data.push(DataEffect::Remove(replaced));
        }
    }
}

#[cfg(test)]
mod tests {
    use nerofs_core::format::FormatStamp;
    use nerofs_core::id::{DatasetId, Generation};
    use nerofs_core::rand::{Rng, SeededRng};
    use nerofs_core::time::Timestamp;
    use nerofs_metadata::schema::Mode;

    use super::*;

    fn id(n: u64) -> InodeId {
        InodeId::new(n).unwrap()
    }

    fn cat(parts: &[&[u8]]) -> Vec<u8> {
        parts.concat()
    }

    fn err_kind(kind: u16, payload: &[u8]) -> ErrorKind {
        decode(kind, payload).unwrap_err().kind()
    }

    const ID1: &[u8] = &[0, 0, 0, 0, 0, 0, 0, 1];
    const ID2: &[u8] = &[0, 0, 0, 0, 0, 0, 0, 2];
    const ID3: &[u8] = &[0, 0, 0, 0, 0, 0, 0, 3];
    const ID4: &[u8] = &[0, 0, 0, 0, 0, 0, 0, 4];
    const ZERO8: &[u8] = &[0; 8];

    fn ts() -> Timestamp {
        Timestamp::new(0, 0).unwrap()
    }

    fn file_inode(size: u64) -> InodeRecord {
        InodeRecord {
            file_type: FileType::Regular,
            mode: Mode::new(0o644).unwrap(),
            uid: 1,
            gid: 2,
            size,
            nlink: 1,
            generation: Generation::INITIAL,
            change: 1,
            parent: None,
            atime: ts(),
            mtime: ts(),
            ctime: ts(),
            btime: ts(),
        }
    }

    fn dir_inode(size: u64) -> InodeRecord {
        InodeRecord {
            file_type: FileType::Directory,
            nlink: 2,
            parent: Some(id(1)),
            ..file_inode(size)
        }
    }

    /// The 99-byte wire form written by hand (WP-1.5 §2.1), independent of `InodeRecord::encode`.
    fn inode_wire(dir: bool, size: u64) -> Vec<u8> {
        let mut v = vec![1, if dir { 2 } else { 1 }, 0, 0];
        v.extend_from_slice(&[0, 0, 0x01, 0xA4]); // mode 0o644
        v.extend_from_slice(&[0, 0, 0, 1]); // uid
        v.extend_from_slice(&[0, 0, 0, 2]); // gid
        v.extend_from_slice(&size.to_be_bytes());
        v.extend_from_slice(&(if dir { 2u32 } else { 1u32 }).to_be_bytes());
        v.extend_from_slice(&[0; 4]); // generation
        v.extend_from_slice(&1u64.to_be_bytes()); // change
        v.extend_from_slice(&(if dir { 1u64 } else { 0u64 }).to_be_bytes()); // parent
        v.extend_from_slice(&[0; 48]); // four timestamps
        v.push(u8::from(!dir)); // locator tag
        v.extend_from_slice(&[0, 0]); // locator length
        assert_eq!(v.len(), 99);
        v
    }

    /// An inode image with its `u16` length prefix, as it appears in a payload.
    fn img(dir: bool, size: u64) -> Vec<u8> {
        cat(&[&[0, 99], &inode_wire(dir, size)])
    }

    fn format() -> FormatRecord {
        FormatRecord::current(DatasetId::from_bytes([0x11; 16]))
    }

    fn new_entry(child_dir: bool) -> NewEntry {
        NewEntry {
            parent: id(1),
            name: b"a".to_vec(),
            child: id(2),
            child_inode: if child_dir {
                dir_inode(0)
            } else {
                file_inode(0)
            },
            parent_inode: dir_inode(1),
        }
    }

    fn removal() -> Removal {
        Removal {
            parent: id(1),
            name: b"a".to_vec(),
            victim: id(2),
            parent_inode: dir_inode(0),
        }
    }

    fn rename_cross_replacing_file() -> Rename {
        Rename {
            src_dir: id(1),
            src_name: b"a".to_vec(),
            dst_dir: id(3),
            dst_name: b"bc".to_vec(),
            moved: id(2),
            moved_inode: file_inode(7),
            src_dir_inode: dir_inode(0),
            dst_dir_inode: Some(dir_inode(2)),
            replaced: Some(id(4)),
            entry_type: FileType::Regular,
        }
    }

    fn rename_same_dir() -> Rename {
        Rename {
            src_dir: id(1),
            src_name: b"a".to_vec(),
            dst_dir: id(1),
            dst_name: b"b".to_vec(),
            moved: id(2),
            moved_inode: dir_inode(0),
            src_dir_inode: dir_inode(1),
            dst_dir_inode: None,
            replaced: None,
            entry_type: FileType::Directory,
        }
    }

    fn write_rec() -> Write {
        Write {
            id: id(2),
            offset: 0x100,
            inode: file_inode(0x103),
            data: vec![1, 2, 3],
        }
    }

    // Indices into `all_golden`.
    const G_RENAME_CROSS: usize = 6;
    const G_RENAME_SAME: usize = 7;

    fn all_golden() -> Vec<(Record, u16, Vec<u8>)> {
        vec![
            (
                Record::Init {
                    format: format(),
                    root_inode: dir_inode(0),
                    limit: 1025,
                },
                KIND_INIT,
                cat(&[
                    &[1],
                    &[0x11; 16],
                    &[0, 1],
                    &[0; 24],
                    &img(true, 0),
                    &[0, 0, 0, 0, 0, 0, 4, 1],
                ]),
            ),
            (
                Record::Alloc { limit: 0x0400 },
                KIND_ALLOC,
                cat(&[&[1], &[0, 0, 0, 0, 0, 0, 4, 0]]),
            ),
            (
                Record::Create(new_entry(false)),
                KIND_CREATE,
                cat(&[&[1], ID1, &[1, b'a'], ID2, &img(false, 0), &img(true, 1)]),
            ),
            (
                Record::Mkdir(new_entry(true)),
                KIND_MKDIR,
                cat(&[&[1], ID1, &[1, b'a'], ID2, &img(true, 0), &img(true, 1)]),
            ),
            (
                Record::Unlink(removal()),
                KIND_UNLINK,
                cat(&[&[1], ID1, &[1, b'a'], ID2, &img(true, 0)]),
            ),
            (
                Record::Rmdir(removal()),
                KIND_RMDIR,
                cat(&[&[1], ID1, &[1, b'a'], ID2, &img(true, 0)]),
            ),
            (
                Record::Rename(rename_cross_replacing_file()),
                KIND_RENAME,
                cat(&[
                    &[1],
                    ID1,
                    &[1, b'a'],
                    ID3,
                    &[2, b'b', b'c'],
                    ID2,
                    &img(false, 7),
                    &img(true, 0),
                    &[0],
                    &img(true, 2),
                    ID4,
                    &[1],
                ]),
            ),
            (
                Record::Rename(rename_same_dir()),
                KIND_RENAME,
                cat(&[
                    &[1],
                    ID1,
                    &[1, b'a'],
                    ID1,
                    &[1, b'b'],
                    ID2,
                    &img(true, 0),
                    &img(true, 1),
                    &[1],
                    ZERO8,
                    &[2],
                ]),
            ),
            (
                Record::Setattr(Setattr {
                    id: id(2),
                    inode: file_inode(0x10),
                    size_changed: true,
                }),
                KIND_SETATTR,
                cat(&[&[1], ID2, &img(false, 0x10), &[1]]),
            ),
            (
                Record::Setattr(Setattr {
                    id: id(2),
                    inode: dir_inode(3),
                    size_changed: false,
                }),
                KIND_SETATTR,
                cat(&[&[1], ID2, &img(true, 3), &[0]]),
            ),
            (
                Record::Write(write_rec()),
                KIND_WRITE,
                cat(&[
                    &[1],
                    ID2,
                    &[0, 0, 0, 0, 0, 0, 1, 0],
                    &img(false, 0x103),
                    &[0, 0, 0, 3, 1, 2, 3],
                ]),
            ),
        ]
    }

    /// Payload of a record that `encode` would refuse.
    fn raw(record: &Record) -> (u16, Vec<u8>) {
        encode_unchecked(record).unwrap()
    }

    fn assert_refused(record: &Record) {
        assert!(encode(record).is_err(), "encode accepted {record:?}");
        let (kind, payload) = raw(record);
        assert_eq!(err_kind(kind, &payload), ErrorKind::Corrupt, "{record:?}");
    }

    #[test]
    fn golden_bytes_and_round_trip_for_every_kind() {
        for (record, kind, bytes) in all_golden() {
            let (k, payload) = encode(&record).unwrap();
            assert_eq!(k, kind, "{record:?}");
            assert_eq!(payload, bytes, "{record:?}");
            assert_eq!(decode(kind, &bytes).unwrap(), record);
        }
    }

    #[test]
    fn unknown_kind_in_vfs_range_is_unsupported_format() {
        for kind in [0x0100, 0x010A, 0x0150, 0x01FF] {
            assert_eq!(
                err_kind(kind, &[1]),
                ErrorKind::UnsupportedFormat,
                "{kind:#x}"
            );
        }
    }

    #[test]
    fn kind_outside_vfs_range_is_corrupt() {
        for kind in [0x0000, 0x0001, 0x00FF, 0x0200, 0xFFFF] {
            assert_eq!(err_kind(kind, &[1]), ErrorKind::Corrupt, "{kind:#x}");
        }
    }

    #[test]
    fn payload_version_other_than_one_is_unsupported_format() {
        for (_, kind, mut bytes) in all_golden() {
            for v in [0u8, 2, 255] {
                bytes[0] = v;
                assert_eq!(err_kind(kind, &bytes), ErrorKind::UnsupportedFormat);
            }
        }
        // An empty payload has no version byte at all.
        assert_eq!(err_kind(KIND_ALLOC, &[]), ErrorKind::Corrupt);
    }

    #[test]
    fn trailing_bytes_are_corrupt() {
        for (_, kind, mut bytes) in all_golden() {
            bytes.push(0);
            assert_eq!(err_kind(kind, &bytes), ErrorKind::Corrupt);
        }
    }

    #[test]
    fn every_truncation_is_corrupt() {
        for (_, kind, bytes) in all_golden() {
            for cut in 0..bytes.len() {
                assert_eq!(
                    err_kind(kind, &bytes[..cut]),
                    ErrorKind::Corrupt,
                    "{kind:#x} cut {cut}"
                );
            }
        }
    }

    #[test]
    fn id_zero_is_corrupt() {
        // Offsets in the CREATE golden: parent at 1, child at 1 + 8 + 2 = 11.
        let (_, kind, create) = all_golden().remove(2);
        assert_eq!(&create[1..9], ID1);
        assert_eq!(&create[11..19], ID2);
        for at in [1usize, 11] {
            let mut b = create.clone();
            b[at..at + 8].fill(0);
            assert_eq!(err_kind(kind, &b), ErrorKind::Corrupt, "create at {at}");
        }
        let (_, kind, unlink) = all_golden().remove(4);
        let mut b = unlink.clone();
        b[11..19].fill(0);
        assert_eq!(err_kind(kind, &b), ErrorKind::Corrupt);
        let (_, kind, setattr) = all_golden().remove(8);
        let mut b = setattr.clone();
        b[1..9].fill(0);
        assert_eq!(err_kind(kind, &b), ErrorKind::Corrupt);
        let (_, kind, write) = all_golden().remove(10);
        let mut b = write.clone();
        b[1..9].fill(0);
        assert_eq!(err_kind(kind, &b), ErrorKind::Corrupt);
        // RENAME: src dir at 1, dst dir at 11, moved at 22 (name lengths 1 and 2).
        for at in [1usize, 11, 22] {
            let mut bytes = all_golden().remove(G_RENAME_CROSS).2;
            bytes[at..at + 8].fill(0);
            assert_eq!(err_kind(KIND_RENAME, &bytes), ErrorKind::Corrupt, "at {at}");
        }
    }

    #[test]
    fn rename_replaced_zero_means_none() {
        let bytes = all_golden().remove(G_RENAME_SAME).2;
        let rec = decode(KIND_RENAME, &bytes).unwrap();
        assert!(matches!(rec, Record::Rename(Rename { replaced: None, .. })));
    }

    #[test]
    fn bad_wire_names_are_corrupt() {
        let (_, kind, create) = all_golden().remove(2);
        // The name is at 9..11 (length 1, byte 'a'); try bad contents of the same length.
        for bad in [0u8, b'/'] {
            let mut b = create.clone();
            b[10] = bad;
            assert_eq!(err_kind(kind, &b), ErrorKind::Corrupt);
        }
        // A zero name length.
        let mut b = create.clone();
        b[9] = 0;
        assert_eq!(err_kind(kind, &b), ErrorKind::Corrupt);
        // First byte of the RENAME destination name (offset 1 + 8 + 2 + 8 + 1).
        let mut rename = all_golden().remove(G_RENAME_CROSS).2;
        assert_eq!(rename[20], b'b');
        rename[20] = 0;
        assert_eq!(err_kind(KIND_RENAME, &rename), ErrorKind::Corrupt);
        rename[20] = b'/';
        assert_eq!(err_kind(KIND_RENAME, &rename), ErrorKind::Corrupt);
    }

    #[test]
    fn name_rules_on_records() {
        for bad in [&b""[..], b"a/b", b"a\0", b".", b"..", &[b'x'; 256]] {
            let mut e = new_entry(false);
            e.name = bad.to_vec();
            if bad.len() > 255 {
                // Not representable on the wire: encode refuses, nothing to decode.
                assert!(encode(&Record::Create(e)).is_err());
                continue;
            }
            assert_refused(&Record::Create(e.clone()));
            assert_refused(&Record::Mkdir(NewEntry {
                child_inode: dir_inode(0),
                ..e
            }));
            let mut u = removal();
            u.name = bad.to_vec();
            assert_refused(&Record::Unlink(u.clone()));
            assert_refused(&Record::Rmdir(u));
            let mut r = rename_cross_replacing_file();
            r.src_name = bad.to_vec();
            assert_refused(&Record::Rename(r));
            let mut r = rename_cross_replacing_file();
            r.dst_name = bad.to_vec();
            assert_refused(&Record::Rename(r));
        }
        let mut e = new_entry(false);
        e.name = vec![b'x'; 255];
        assert!(encode(&Record::Create(e)).is_ok());
        let mut e = new_entry(false);
        e.name = b"...".to_vec();
        assert!(encode(&Record::Create(e)).is_ok());
    }

    #[test]
    fn lengths_beyond_the_remaining_input_are_corrupt() {
        let v = cat(&[&[1], ID1, &[255, b'a']]);
        assert_eq!(err_kind(KIND_CREATE, &v), ErrorKind::Corrupt);
        let v = cat(&[&[1], ID2, &[0xFF, 0xFF, 1, 2]]);
        assert_eq!(err_kind(KIND_SETATTR, &v), ErrorKind::Corrupt);
        let v = cat(&[
            &[1],
            ID2,
            ZERO8,
            &img(false, 0),
            &[0x00, 0x7F, 0xFF, 0xFF, 1],
        ]);
        assert_eq!(err_kind(KIND_WRITE, &v), ErrorKind::Corrupt);
        let v = cat(&[
            &[1],
            ID2,
            ZERO8,
            &img(false, 0),
            &[0xFF, 0xFF, 0xFF, 0xFF, 1],
        ]);
        assert_eq!(err_kind(KIND_WRITE, &v), ErrorKind::Corrupt);
    }

    fn write_payload(offset: u64, size: u64, len: u32, data: &[u8]) -> Vec<u8> {
        cat(&[
            &[1],
            ID2,
            &offset.to_be_bytes(),
            &img(false, size),
            &len.to_be_bytes(),
            data,
        ])
    }

    #[test]
    fn write_limits() {
        let max = u32::try_from(MAX_IO).unwrap();
        let ok = vec![7u8; MAX_IO];
        let r = decode(KIND_WRITE, &write_payload(0, MAX_IO as u64, max, &ok)).unwrap();
        assert!(matches!(&r, Record::Write(w) if w.data.len() == MAX_IO));
        let (k, again) = encode(&r).unwrap();
        assert_eq!(k, KIND_WRITE);
        assert_eq!(again, write_payload(0, MAX_IO as u64, max, &ok));
        let big = vec![7u8; MAX_IO + 1];
        assert_eq!(
            err_kind(
                KIND_WRITE,
                &write_payload(0, MAX_IO as u64 + 1, max + 1, &big)
            ),
            ErrorKind::Corrupt
        );
        assert_eq!(
            err_kind(KIND_WRITE, &write_payload(0, 100, max + 1, &[])),
            ErrorKind::Corrupt
        );
        // offset + len boundaries (the image size must cover the end).
        assert!(
            decode(
                KIND_WRITE,
                &write_payload(MAX_FILE_SIZE - 3, MAX_FILE_SIZE, 3, &[1, 2, 3])
            )
            .is_ok()
        );
        assert_eq!(
            err_kind(
                KIND_WRITE,
                &write_payload(MAX_FILE_SIZE - 2, MAX_FILE_SIZE, 3, &[1, 2, 3])
            ),
            ErrorKind::Corrupt
        );
        assert_eq!(
            err_kind(KIND_WRITE, &write_payload(u64::MAX, 0, 1, &[1])),
            ErrorKind::Corrupt
        );
        assert!(
            decode(
                KIND_WRITE,
                &write_payload(MAX_FILE_SIZE, MAX_FILE_SIZE, 0, &[])
            )
            .is_ok()
        );
    }

    #[test]
    fn write_image_must_cover_the_range_and_be_a_file() {
        // Size one byte short of offset + len.
        assert_eq!(
            err_kind(KIND_WRITE, &write_payload(0x100, 0x102, 3, &[1, 2, 3])),
            ErrorKind::Corrupt
        );
        assert!(decode(KIND_WRITE, &write_payload(0x100, 0x103, 3, &[1, 2, 3])).is_ok());
        let mut w = write_rec();
        w.inode = dir_inode(0x103);
        assert_refused(&Record::Write(w));
        let mut w = write_rec();
        w.inode.size = 0x102;
        assert_refused(&Record::Write(w));
        let mut w = write_rec();
        w.data = vec![0; MAX_IO + 1];
        w.inode.size = MAX_IO as u64 + 1 + 0x100;
        assert!(encode(&Record::Write(w)).is_err());
        let mut w = write_rec();
        w.offset = MAX_FILE_SIZE;
        w.inode.size = MAX_FILE_SIZE;
        assert!(encode(&Record::Write(w)).is_err());
    }

    #[test]
    fn rename_flag_and_type_bytes_are_checked() {
        let same = all_golden().remove(G_RENAME_SAME).2;
        let flag_at = same.len() - 10; // flag, replaced (8), type
        assert_eq!(same[flag_at], 1);
        for flag in [2u8, 3, 255] {
            let mut b = same.clone();
            b[flag_at] = flag;
            assert_eq!(err_kind(KIND_RENAME, &b), ErrorKind::Corrupt);
        }
        for t in [0u8, 3, 255] {
            let mut b = same.clone();
            let last = b.len() - 1;
            b[last] = t;
            assert_eq!(err_kind(KIND_RENAME, &b), ErrorKind::Corrupt);
        }
        // Flag 0 promises a destination image that is not there.
        let mut b = same;
        b[flag_at] = 0;
        assert_eq!(err_kind(KIND_RENAME, &b), ErrorKind::Corrupt);
    }

    #[test]
    fn rename_entry_type_must_match_the_moved_inode() {
        let mut r = rename_cross_replacing_file();
        r.entry_type = FileType::Directory;
        assert_refused(&Record::Rename(r));
        let mut r = rename_same_dir();
        r.entry_type = FileType::Regular;
        assert_refused(&Record::Rename(r));
    }

    #[test]
    fn same_dir_flag_must_match_the_ids() {
        // Flag 1 (no destination image) with different directories.
        let mut r = rename_cross_replacing_file();
        r.dst_dir_inode = None;
        assert_refused(&Record::Rename(r));
        // Flag 0 (destination image) with the same directory.
        let mut r = rename_same_dir();
        r.dst_dir_inode = Some(dir_inode(1));
        assert_refused(&Record::Rename(r));
    }

    #[test]
    fn rename_id_relations_are_checked() {
        let mut r = rename_cross_replacing_file();
        r.replaced = Some(r.moved);
        assert_refused(&Record::Rename(r));
        for bad in [id(1), id(3)] {
            // moved: the root, or a directory of the rename (dirs are 1 and 3).
            let mut r = rename_cross_replacing_file();
            r.moved = bad;
            assert_refused(&Record::Rename(r));
            // replaced.
            let mut r = rename_cross_replacing_file();
            r.replaced = Some(bad);
            assert_refused(&Record::Rename(r));
        }
        // The root as moved or replaced when it is not one of the rename's directories.
        let mut r = rename_cross_replacing_file();
        r.src_dir = id(5);
        r.moved = id(1);
        assert_refused(&Record::Rename(r));
        let mut r = rename_cross_replacing_file();
        r.src_dir = id(5);
        r.replaced = Some(id(1));
        assert_refused(&Record::Rename(r));
        // Same directory and the same name.
        let mut r = rename_same_dir();
        r.dst_name = r.src_name.clone();
        assert_refused(&Record::Rename(r));
        // Same name across directories is fine.
        let mut r = rename_cross_replacing_file();
        r.dst_name = r.src_name.clone();
        assert!(encode(&Record::Rename(r)).is_ok());
    }

    #[test]
    fn new_and_removed_ids_are_checked() {
        // The new or removed inode is the root, or its own parent.
        for bad in [id(1), id(7)] {
            let mut e = new_entry(false);
            e.parent = id(7);
            e.child = bad;
            assert_refused(&Record::Create(e));
            let mut e = new_entry(true);
            e.parent = id(7);
            e.child = bad;
            assert_refused(&Record::Mkdir(e));
            let mut e = removal();
            e.parent = id(7);
            e.victim = bad;
            assert_refused(&Record::Unlink(e.clone()));
            assert_refused(&Record::Rmdir(e));
        }
    }

    #[test]
    fn inode_images_are_decoded_and_type_checked() {
        // Create: the child must be a file, the parent a directory.
        let mut e = new_entry(false);
        e.child_inode = dir_inode(0);
        assert_refused(&Record::Create(e));
        let mut e = new_entry(true);
        e.child_inode = file_inode(0);
        assert_refused(&Record::Mkdir(e));
        let mut e = new_entry(false);
        e.parent_inode = file_inode(0);
        assert_refused(&Record::Create(e));
        let mut e = new_entry(true);
        e.parent_inode = file_inode(0);
        assert_refused(&Record::Mkdir(e));
        let mut u = removal();
        u.parent_inode = file_inode(0);
        assert_refused(&Record::Unlink(u.clone()));
        assert_refused(&Record::Rmdir(u));
        let mut r = rename_cross_replacing_file();
        r.src_dir_inode = file_inode(0);
        assert_refused(&Record::Rename(r));
        let mut r = rename_cross_replacing_file();
        r.dst_dir_inode = Some(file_inode(0));
        assert_refused(&Record::Rename(r));
        // INIT root.
        let rec = Record::Init {
            format: format(),
            root_inode: file_inode(0),
            limit: 1025,
        };
        assert_refused(&rec);
        // SETATTR with a size change on a directory.
        let rec = Record::Setattr(Setattr {
            id: id(2),
            inode: dir_inode(3),
            size_changed: true,
        });
        assert_refused(&rec);
    }

    #[test]
    fn malformed_inode_images_are_corrupt() {
        let (_, kind, good) = all_golden().remove(8); // SETATTR: image at 9..110
        assert_eq!(&good[9..11], &[0, 99]);
        // Wrong length prefixes.
        for len in [0u16, 98, 100, 0xFFFF] {
            let mut b = good.clone();
            b[9..11].copy_from_slice(&len.to_be_bytes());
            assert_eq!(err_kind(kind, &b), ErrorKind::Corrupt, "len {len}");
        }
        // Damage inside the image: type, flags, mode, locator tag, locator length.
        for (off, val) in [(1usize, 9u8), (2, 1), (4, 0xFF), (96, 7), (98, 1)] {
            let mut b = good.clone();
            b[11 + off] = val;
            assert_eq!(err_kind(kind, &b), ErrorKind::Corrupt, "off {off}");
        }
        // An unknown inode record version is a format question, not damage (INV-9).
        for v in [0u8, 2, 255] {
            let mut b = good.clone();
            b[11] = v;
            assert_eq!(
                err_kind(kind, &b),
                ErrorKind::UnsupportedFormat,
                "version {v}"
            );
        }
    }

    #[test]
    fn image_sizes_and_parent_links_are_checked() {
        // WRITE image size above MAX_FILE_SIZE (the range itself is small).
        let mut w = write_rec();
        w.inode.size = MAX_FILE_SIZE + 1;
        assert_refused(&Record::Write(w));
        // CREATE and MKDIR: the child starts empty.
        let mut e = new_entry(false);
        e.child_inode.size = 1;
        assert_refused(&Record::Create(e));
        let mut e = new_entry(true);
        e.child_inode.size = 1;
        assert_refused(&Record::Mkdir(e));
        // MKDIR: nlink 2, and the child names its parent.
        for nlink in [0u32, 1, 3] {
            let mut e = new_entry(true);
            e.child_inode.nlink = nlink;
            assert_refused(&Record::Mkdir(e));
        }
        for parent in [None, Some(id(5))] {
            let mut e = new_entry(true);
            e.child_inode.parent = parent;
            assert_refused(&Record::Mkdir(e));
        }
        // Regular file images carry no parent link: CREATE child, moved file, WRITE, SETATTR.
        let mut e = new_entry(false);
        e.child_inode.parent = Some(id(1));
        assert_refused(&Record::Create(e));
        let mut r = rename_cross_replacing_file();
        r.moved_inode.parent = Some(id(3));
        assert_refused(&Record::Rename(r));
        let mut w = write_rec();
        w.inode.parent = Some(id(1));
        assert_refused(&Record::Write(w));
        for size_changed in [false, true] {
            let mut inode = file_inode(4);
            inode.parent = Some(id(1));
            assert_refused(&Record::Setattr(Setattr {
                id: id(2),
                inode,
                size_changed,
            }));
        }
        // A moved directory names its new parent: the destination directory, which is also
        // the source directory for a move within one directory.
        let mut r = rename_same_dir();
        r.moved_inode.parent = Some(id(9));
        assert_refused(&Record::Rename(r));
        let mut r = rename_same_dir();
        r.moved_inode.parent = None;
        assert_refused(&Record::Rename(r));
        let mut r = rename_cross_replacing_file();
        r.entry_type = FileType::Directory;
        r.replaced = None;
        r.moved_inode = dir_inode(0); // parent is 1 = the source, not the destination (3)
        assert_refused(&Record::Rename(r.clone()));
        r.moved_inode.parent = Some(id(3));
        assert!(encode(&Record::Rename(r)).is_ok());
    }

    #[test]
    fn setattr_flags() {
        let mk = |flags: u8| cat(&[&[1], ID2, &img(false, 5), &[flags]]);
        assert!(decode(KIND_SETATTR, &mk(1)).is_ok());
        assert!(decode(KIND_SETATTR, &mk(0)).is_ok());
        for flags in [2u8, 3, 0x80, 0xFF] {
            assert_eq!(err_kind(KIND_SETATTR, &mk(flags)), ErrorKind::Corrupt);
        }
        // A missing flag byte.
        let b = cat(&[&[1], ID2, &img(false, 5)]);
        assert_eq!(err_kind(KIND_SETATTR, &b), ErrorKind::Corrupt);
        // The old trailing size field is now trailing garbage.
        let b = cat(&[&[1], ID2, &img(false, 5), &[1], &[0, 0, 0, 0, 0, 0, 0, 5]]);
        assert_eq!(err_kind(KIND_SETATTR, &b), ErrorKind::Corrupt);
        // A size above MAX_FILE_SIZE in the image.
        let rec = Record::Setattr(Setattr {
            id: id(2),
            inode: file_inode(MAX_FILE_SIZE + 1),
            size_changed: true,
        });
        assert_refused(&rec);
        let rec = Record::Setattr(Setattr {
            id: id(2),
            inode: file_inode(MAX_FILE_SIZE),
            size_changed: true,
        });
        assert!(encode(&rec).is_ok());
    }

    #[test]
    fn limits_below_two_are_corrupt() {
        for limit in [0u64, 1] {
            assert_refused(&Record::Alloc { limit });
            assert_refused(&Record::Init {
                format: format(),
                root_inode: dir_inode(0),
                limit,
            });
        }
        assert!(encode(&Record::Alloc { limit: 2 }).is_ok());
        assert!(encode(&Record::Alloc { limit: u64::MAX }).is_ok());
    }

    #[test]
    fn init_stamp_is_checked_against_the_schema() {
        let with = |stamp: FormatStamp| Record::Init {
            format: FormatRecord {
                stamp,
                dataset: DatasetId::from_bytes([0x11; 16]),
            },
            root_inode: dir_inode(0),
            limit: 1025,
        };
        let base = FormatStamp::current(SCHEMA_FORMAT);
        let bad_stamps = [
            FormatStamp { version: 2, ..base },
            FormatStamp { version: 0, ..base },
            FormatStamp {
                incompat: 1,
                ..base
            },
            FormatStamp {
                incompat: 1 << 63,
                ..base
            },
        ];
        for stamp in bad_stamps {
            let rec = with(stamp);
            assert_eq!(
                encode(&rec).unwrap_err().kind(),
                ErrorKind::UnsupportedFormat
            );
            let (kind, payload) = raw(&rec);
            assert_eq!(err_kind(kind, &payload), ErrorKind::UnsupportedFormat);
        }
        // Unknown compat and ro_compat bits are readable (ro_compat means read-only access).
        for stamp in [
            FormatStamp { compat: 5, ..base },
            FormatStamp {
                ro_compat: 1,
                ..base
            },
        ] {
            let rec = with(stamp);
            let (kind, payload) = encode(&rec).unwrap();
            assert_eq!(decode(kind, &payload).unwrap(), rec);
        }
        // A truncated stamp is corrupt, not unsupported.
        let (_, kind, good) = all_golden().remove(0);
        assert_eq!(err_kind(kind, &good[..20]), ErrorKind::Corrupt);
    }

    // ----- effects -----

    fn inode_put(n: u64, i: &InodeRecord) -> EngineEffect {
        EngineEffect::PutInode(id(n), i.encode().to_vec())
    }

    #[test]
    fn effects_init() {
        let rec = all_golden().remove(0).0;
        let fx = effects(&rec);
        let mut f = vec![0, 1];
        f.extend_from_slice(&[0; 24]);
        f.extend_from_slice(&[0x11; 16]);
        assert_eq!(
            fx.engine,
            vec![
                EngineEffect::PutFormat(f),
                inode_put(1, &dir_inode(0)),
                EngineEffect::PutAllocLimit(1025),
                EngineEffect::PutCheckpoint(0),
            ]
        );
        assert!(fx.data.is_empty());
    }

    #[test]
    fn effects_alloc() {
        let fx = effects(&Record::Alloc { limit: 2048 });
        assert_eq!(fx.engine, vec![EngineEffect::PutAllocLimit(2048)]);
        assert!(fx.data.is_empty());
    }

    #[test]
    fn effects_create_and_mkdir() {
        let dirent = |t| EngineEffect::PutDirent {
            parent: id(1),
            name: b"a".to_vec(),
            child: id(2),
            file_type: t,
        };
        let fx = effects(&Record::Create(new_entry(false)));
        assert_eq!(
            fx.engine,
            vec![
                inode_put(2, &file_inode(0)),
                dirent(1),
                inode_put(1, &dir_inode(1))
            ]
        );
        assert_eq!(fx.data, vec![DataEffect::CreateEmpty(id(2))]);
        let fx = effects(&Record::Mkdir(new_entry(true)));
        assert_eq!(
            fx.engine,
            vec![
                inode_put(2, &dir_inode(0)),
                dirent(2),
                inode_put(1, &dir_inode(1))
            ]
        );
        assert!(fx.data.is_empty());
    }

    #[test]
    fn effects_unlink_and_rmdir() {
        let engine = vec![
            EngineEffect::DeleteDirent {
                parent: id(1),
                name: b"a".to_vec(),
            },
            EngineEffect::DeleteInode(id(2)),
            inode_put(1, &dir_inode(0)),
        ];
        let fx = effects(&Record::Unlink(removal()));
        assert_eq!(fx.engine, engine);
        assert_eq!(fx.data, vec![DataEffect::Remove(id(2))]);
        let fx = effects(&Record::Rmdir(removal()));
        assert_eq!(fx.engine, engine);
        assert!(fx.data.is_empty());
    }

    #[test]
    fn effects_rename_same_dir() {
        let fx = effects(&Record::Rename(rename_same_dir()));
        assert_eq!(
            fx.engine,
            vec![
                EngineEffect::DeleteDirent {
                    parent: id(1),
                    name: b"a".to_vec()
                },
                EngineEffect::PutDirent {
                    parent: id(1),
                    name: b"b".to_vec(),
                    child: id(2),
                    file_type: 2
                },
                inode_put(2, &dir_inode(0)),
                inode_put(1, &dir_inode(1)),
            ]
        );
        assert!(fx.data.is_empty());
    }

    #[test]
    fn effects_rename_cross_dir_without_replacement() {
        let mut r = rename_cross_replacing_file();
        r.replaced = None;
        let fx = effects(&Record::Rename(r));
        assert_eq!(
            fx.engine,
            vec![
                EngineEffect::DeleteDirent {
                    parent: id(1),
                    name: b"a".to_vec()
                },
                EngineEffect::PutDirent {
                    parent: id(3),
                    name: b"bc".to_vec(),
                    child: id(2),
                    file_type: 1
                },
                inode_put(2, &file_inode(7)),
                inode_put(1, &dir_inode(0)),
                inode_put(3, &dir_inode(2)),
            ]
        );
        assert!(fx.data.is_empty());
    }

    #[test]
    fn effects_rename_replacing_a_file_removes_its_data() {
        let fx = effects(&Record::Rename(rename_cross_replacing_file()));
        assert_eq!(fx.engine.last(), Some(&EngineEffect::DeleteInode(id(4))));
        assert_eq!(fx.engine.len(), 6);
        assert_eq!(fx.data, vec![DataEffect::Remove(id(4))]);
    }

    #[test]
    fn effects_rename_replacing_a_directory_deletes_the_inode_only() {
        let mut r = rename_same_dir();
        r.replaced = Some(id(9));
        let fx = effects(&Record::Rename(r));
        assert_eq!(fx.engine.last(), Some(&EngineEffect::DeleteInode(id(9))));
        assert_eq!(fx.engine.len(), 5);
        assert!(fx.data.is_empty());
    }

    #[test]
    fn effects_setattr_and_write() {
        let fx = effects(&Record::Setattr(Setattr {
            id: id(2),
            inode: file_inode(16),
            size_changed: true,
        }));
        assert_eq!(fx.engine, vec![inode_put(2, &file_inode(16))]);
        assert_eq!(fx.data, vec![DataEffect::Truncate(id(2), 16)]);
        let fx = effects(&Record::Setattr(Setattr {
            id: id(2),
            inode: file_inode(16),
            size_changed: false,
        }));
        assert_eq!(fx.engine, vec![inode_put(2, &file_inode(16))]);
        assert!(fx.data.is_empty());
        let fx = effects(&Record::Write(write_rec()));
        assert_eq!(fx.engine, vec![inode_put(2, &file_inode(0x103))]);
        assert_eq!(
            fx.data,
            vec![DataEffect::WriteAt(id(2), 0x100, vec![1, 2, 3])]
        );
    }

    // ----- no-panic loop -----

    #[test]
    fn random_bytes_never_panic_and_accepted_payloads_are_canonical() {
        let mut rng = SeededRng::new(0x5EED_0015);
        let kinds: Vec<u16> = (0x00FF..=0x010B)
            .chain([0x0000, 0x01FF, 0x0200, 0xFFFF])
            .collect();
        let mut accepted = 0u32;
        for &kind in &kinds {
            for i in 0..3000u32 {
                let len = usize::try_from(rng.next_u64().unwrap() % 160).unwrap();
                let mut buf = vec![0u8; len];
                rng.fill_bytes(&mut buf).unwrap();
                // Bias towards structure: a valid version, then mostly-zero ids and lengths.
                if i % 2 == 0
                    && let Some(b) = buf.first_mut()
                {
                    *b = 1;
                }
                if i % 4 == 0 {
                    for (n, b) in buf.iter_mut().enumerate() {
                        if n % 8 < 6 {
                            *b = 0;
                        }
                    }
                    if let Some(b) = buf.first_mut() {
                        *b = 1;
                    }
                }
                if let Ok(record) = decode(kind, &buf) {
                    accepted += 1;
                    let (k, again) = encode(&record).unwrap();
                    assert_eq!((k, again.as_slice()), (kind, buf.as_slice()));
                    let _ = effects(&record);
                }
            }
        }
        assert!(accepted > 0, "the loop never reached a valid record");
    }

    #[test]
    fn mutated_golden_payloads_never_panic_and_stay_canonical() {
        // Random structure-aware noise: flip bytes of valid payloads, which reaches the inode
        // and relation checks that fully random bytes almost never get to.
        let mut rng = SeededRng::new(0xB1_0015);
        let mut accepted = 0u32;
        for (_, kind, bytes) in all_golden() {
            for _ in 0..4000 {
                let mut b = bytes.clone();
                for _ in 0..=(rng.next_u64().unwrap() % 3) {
                    let at = usize::try_from(rng.next_u64().unwrap()).unwrap() % b.len();
                    let v = u8::try_from(rng.next_u64().unwrap() % 256).unwrap();
                    if let Some(slot) = b.get_mut(at) {
                        *slot = v;
                    }
                }
                if let Ok(record) = decode(kind, &b) {
                    accepted += 1;
                    let (k, again) = encode(&record).unwrap();
                    assert_eq!((k, again.as_slice()), (kind, b.as_slice()));
                    let _ = effects(&record);
                }
            }
        }
        assert!(accepted > 0);
    }
}
