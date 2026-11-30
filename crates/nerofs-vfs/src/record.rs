// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Mohamed-DN and NeroFS contributors
// Additional permission under AGPL-3.0 section 7: NeroFS Plugin Exception 1.0 (LICENSE-EXCEPTION.md)

//! VFS journal records (`WP-1.5.md` §3): payload codec and the mapping from a record to its
//! engine and data effects.
//!
//! A payload is a `u8` payload version (1) followed by big-endian fields. Primitives: `id` = `u64`
//! (non-zero); `name` = `u8` length (1..=255) + bytes, without NUL or `/`; `inode` = `u16` length +
//! bytes (an opaque inode record: this module checks only the length, the applier decodes it with
//! the schema); `bytes` = `u32` length + bytes.
//!
//! Every record carries post-images, so applying it is a blind put/delete (R-1.5-2). The decoder
//! accepts exactly what the encoder emits: any accepted payload re-encodes to the same bytes.
//!
//! Kinds `0x0100..=0x01FF` belong to the VFS. An unknown kind in that range is
//! [`ErrorKind::UnsupportedFormat`] (refuse to open); a kind outside it is [`ErrorKind::Corrupt`].
//! Every length is checked against the remaining input before anything is allocated.

use nerofs_core::id::{DatasetId, InodeId};
use nerofs_core::{Error, ErrorKind, Result};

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
/// Length of the opaque schema stamp inside INIT.
pub const STAMP_LEN: usize = 26;
/// Dirent type byte of a regular file.
pub const FILE_TYPE_REGULAR: u8 = 1;
/// Dirent type byte of a directory.
pub const FILE_TYPE_DIRECTORY: u8 = 2;

const NAME_MAX: usize = 255;
const SETATTR_SIZE_BIT: u8 = 1;

/// CREATE and MKDIR payload: a new child entry plus the post-images of the child and the parent.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NewEntry {
    /// Parent directory.
    pub parent: InodeId,
    /// Entry name (1..=255 bytes, no NUL or `/`).
    pub name: Vec<u8>,
    /// The new inode.
    pub child: InodeId,
    /// Opaque inode record of the child.
    pub child_inode: Vec<u8>,
    /// Opaque inode record of the parent after the change.
    pub parent_inode: Vec<u8>,
}

/// UNLINK and RMDIR payload: a removed entry plus the post-image of the parent.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Removal {
    /// Parent directory.
    pub parent: InodeId,
    /// Entry name (1..=255 bytes, no NUL or `/`).
    pub name: Vec<u8>,
    /// The removed inode.
    pub victim: InodeId,
    /// Opaque inode record of the parent after the change.
    pub parent_inode: Vec<u8>,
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
    /// Opaque inode record of the moved inode after the change.
    pub moved_inode: Vec<u8>,
    /// Opaque inode record of the source directory after the change.
    pub src_dir_inode: Vec<u8>,
    /// Opaque inode record of the destination directory after the change; `None` when the
    /// source and destination directory are the same (wire flag 1), `Some` otherwise (flag 0).
    pub dst_dir_inode: Option<Vec<u8>>,
    /// The inode replaced at the destination, if any.
    pub replaced: Option<InodeId>,
    /// Dirent type of the moved entry ([`FILE_TYPE_REGULAR`] or [`FILE_TYPE_DIRECTORY`]). A rename
    /// only replaces an entry of the same type, so this is also the type of `replaced`.
    pub entry_type: u8,
}

/// SETATTR payload.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Setattr {
    /// The inode.
    pub id: InodeId,
    /// Opaque inode record after the change.
    pub inode: Vec<u8>,
    /// New file size when the size changed (wire flag bit 0); the data plane truncates or
    /// extends to it. At most [`MAX_FILE_SIZE`].
    pub size: Option<u64>,
}

/// WRITE payload.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Write {
    /// The file.
    pub id: InodeId,
    /// Byte offset of the first byte written.
    pub offset: u64,
    /// Opaque inode record after the write.
    pub inode: Vec<u8>,
    /// The bytes (at most [`MAX_IO`]; `offset + len` at most [`MAX_FILE_SIZE`]).
    pub data: Vec<u8>,
}

/// A decoded VFS journal record.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Record {
    /// Dataset initialisation.
    Init {
        /// The dataset.
        dataset: DatasetId,
        /// Opaque schema stamp (fixed [`STAMP_LEN`] bytes).
        stamp: [u8; STAMP_LEN],
        /// Opaque inode record of the root directory.
        root_inode: Vec<u8>,
        /// First inode-id reservation limit.
        limit: u64,
    },
    /// Inode-id reservation: ids below `limit` may have been handed out.
    Alloc {
        /// The new limit.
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
    /// Put key `I` + id: an opaque inode record.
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
        /// Dirent type byte.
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

fn invalid(msg: &'static str) -> Error {
    Error::new(ErrorKind::InvalidArgument, msg)
}

fn check_name(name: &[u8]) -> bool {
    !name.is_empty() && name.len() <= NAME_MAX && !name.iter().any(|&b| b == 0 || b == b'/')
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
        let bytes = self.take(len)?;
        if !check_name(bytes) {
            return Err(corrupt("VFS record holds an invalid name"));
        }
        Ok(bytes.to_vec())
    }

    fn inode(&mut self) -> Result<Vec<u8>> {
        let len = usize::from(self.u16()?);
        Ok(self.take(len)?.to_vec())
    }

    fn finish(self) -> Result<()> {
        if self.buf.is_empty() {
            Ok(())
        } else {
            Err(corrupt("VFS record payload has trailing bytes"))
        }
    }
}

/// Decodes the payload of a VFS record.
///
/// # Errors
///
/// [`ErrorKind::UnsupportedFormat`] for an unknown kind inside `0x0100..=0x01FF` or a payload
/// version other than 1; [`ErrorKind::Corrupt`] for a kind outside that range, truncation,
/// trailing bytes, id 0, an invalid name, an oversized write, offset + length or size above
/// [`MAX_FILE_SIZE`], a bad RENAME flag or entry type, or a non-zero reserved SETATTR flag bit.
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
            dataset: DatasetId::from_bytes(r.array()?),
            stamp: r.array()?,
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
    Ok(record)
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
    let entry_type = r.u8()?;
    if entry_type != FILE_TYPE_REGULAR && entry_type != FILE_TYPE_DIRECTORY {
        return Err(corrupt("RENAME entry type is not 1 or 2"));
    }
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
    if flags & !SETATTR_SIZE_BIT != 0 {
        return Err(corrupt("SETATTR reserved flag bit is set"));
    }
    let size = if flags & SETATTR_SIZE_BIT != 0 {
        let size = r.u64()?;
        if size > MAX_FILE_SIZE {
            return Err(corrupt("SETATTR size exceeds the maximum file size"));
        }
        Some(size)
    } else {
        None
    };
    Ok(Setattr { id, inode, size })
}

fn decode_write(r: &mut Reader<'_>) -> Result<Write> {
    let id = r.id()?;
    let offset = r.u64()?;
    let inode = r.inode()?;
    let len = usize::try_from(r.u32()?).map_err(|_| corrupt("WRITE data is too large"))?;
    if len > MAX_IO {
        return Err(corrupt("WRITE data exceeds MAX_IO"));
    }
    let data = r.take(len)?.to_vec();
    if !offset_len_ok(offset, len) {
        return Err(corrupt("WRITE end exceeds the maximum file size"));
    }
    Ok(Write {
        id,
        offset,
        inode,
        data,
    })
}

fn offset_len_ok(offset: u64, len: usize) -> bool {
    u64::try_from(len)
        .ok()
        .and_then(|l| offset.checked_add(l))
        .is_some_and(|end| end <= MAX_FILE_SIZE)
}

fn put_id(out: &mut Vec<u8>, id: InodeId) {
    out.extend_from_slice(&id.to_be_bytes());
}

fn put_name(out: &mut Vec<u8>, name: &[u8]) -> Result<()> {
    if !check_name(name) {
        return Err(invalid(
            "name is empty, longer than 255 bytes or holds NUL or '/'",
        ));
    }
    let len = u8::try_from(name.len()).map_err(|_| invalid("name is longer than 255 bytes"))?;
    out.push(len);
    out.extend_from_slice(name);
    Ok(())
}

fn put_inode(out: &mut Vec<u8>, inode: &[u8]) -> Result<()> {
    let len = u16::try_from(inode.len())
        .map_err(|_| invalid("inode record is longer than 65535 bytes"))?;
    out.extend_from_slice(&len.to_be_bytes());
    out.extend_from_slice(inode);
    Ok(())
}

/// Encodes a record as `(kind, payload)`; the payload starts with the payload version.
///
/// # Errors
///
/// [`ErrorKind::InvalidArgument`] when the record cannot be represented: an invalid name, an
/// inode record over 65 535 bytes, WRITE data over [`MAX_IO`], offset + length or SETATTR size
/// above [`MAX_FILE_SIZE`], or a RENAME entry type other than 1 or 2. These are the conditions
/// [`decode`] refuses, so what `encode` emits always decodes.
pub fn encode(record: &Record) -> Result<(u16, Vec<u8>)> {
    let mut out = vec![PAYLOAD_VERSION];
    let kind = match record {
        Record::Init {
            dataset,
            stamp,
            root_inode,
            limit,
        } => {
            out.extend_from_slice(&dataset.to_bytes());
            out.extend_from_slice(stamp);
            put_inode(&mut out, root_inode)?;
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
            put_inode(&mut out, &e.inode)?;
            match e.size {
                Some(size) if size <= MAX_FILE_SIZE => {
                    out.push(SETATTR_SIZE_BIT);
                    out.extend_from_slice(&size.to_be_bytes());
                }
                Some(_) => return Err(invalid("SETATTR size exceeds the maximum file size")),
                None => out.push(0),
            }
            KIND_SETATTR
        }
        Record::Write(e) => {
            if e.data.len() > MAX_IO || !offset_len_ok(e.offset, e.data.len()) {
                return Err(invalid(
                    "WRITE data is too large or ends beyond the maximum file size",
                ));
            }
            let len =
                u32::try_from(e.data.len()).map_err(|_| invalid("WRITE data is too large"))?;
            put_id(&mut out, e.id);
            out.extend_from_slice(&e.offset.to_be_bytes());
            put_inode(&mut out, &e.inode)?;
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
    put_inode(out, &e.child_inode)?;
    put_inode(out, &e.parent_inode)
}

fn encode_removal(out: &mut Vec<u8>, e: &Removal) -> Result<()> {
    put_id(out, e.parent);
    put_name(out, &e.name)?;
    put_id(out, e.victim);
    put_inode(out, &e.parent_inode)
}

fn encode_rename(out: &mut Vec<u8>, e: &Rename) -> Result<()> {
    if e.entry_type != FILE_TYPE_REGULAR && e.entry_type != FILE_TYPE_DIRECTORY {
        return Err(invalid("RENAME entry type is not 1 or 2"));
    }
    put_id(out, e.src_dir);
    put_name(out, &e.src_name)?;
    put_id(out, e.dst_dir);
    put_name(out, &e.dst_name)?;
    put_id(out, e.moved);
    put_inode(out, &e.moved_inode)?;
    put_inode(out, &e.src_dir_inode)?;
    match &e.dst_dir_inode {
        None => out.push(1),
        Some(inode) => {
            out.push(0);
            put_inode(out, inode)?;
        }
    }
    out.extend_from_slice(&e.replaced.map_or(0, InodeId::get).to_be_bytes());
    out.push(e.entry_type);
    Ok(())
}

/// Maps a record to its engine and data effects (`WP-1.5.md` §3.2), in application order.
#[must_use]
pub fn effects(record: &Record) -> Effects {
    let mut fx = Effects::default();
    match record {
        Record::Init {
            dataset,
            stamp,
            root_inode,
            limit,
        } => {
            let mut format = stamp.to_vec();
            format.extend_from_slice(&dataset.to_bytes());
            fx.engine.push(EngineEffect::PutFormat(format));
            fx.engine
                .push(EngineEffect::PutInode(InodeId::ROOT, root_inode.clone()));
            fx.engine.push(EngineEffect::PutAllocLimit(*limit));
            fx.engine.push(EngineEffect::PutCheckpoint(0));
        }
        Record::Alloc { limit } => fx.engine.push(EngineEffect::PutAllocLimit(*limit)),
        Record::Create(e) => {
            new_entry_effects(&mut fx, e, FILE_TYPE_REGULAR);
            fx.data.push(DataEffect::CreateEmpty(e.child));
        }
        Record::Mkdir(e) => new_entry_effects(&mut fx, e, FILE_TYPE_DIRECTORY),
        Record::Unlink(e) => {
            removal_effects(&mut fx, e);
            fx.data.push(DataEffect::Remove(e.victim));
        }
        Record::Rmdir(e) => removal_effects(&mut fx, e),
        Record::Rename(e) => rename_effects(&mut fx, e),
        Record::Setattr(e) => {
            fx.engine
                .push(EngineEffect::PutInode(e.id, e.inode.clone()));
            if let Some(size) = e.size {
                fx.data.push(DataEffect::Truncate(e.id, size));
            }
        }
        Record::Write(e) => {
            fx.engine
                .push(EngineEffect::PutInode(e.id, e.inode.clone()));
            fx.data
                .push(DataEffect::WriteAt(e.id, e.offset, e.data.clone()));
        }
    }
    fx
}

fn new_entry_effects(fx: &mut Effects, e: &NewEntry, file_type: u8) {
    fx.engine
        .push(EngineEffect::PutInode(e.child, e.child_inode.clone()));
    fx.engine.push(EngineEffect::PutDirent {
        parent: e.parent,
        name: e.name.clone(),
        child: e.child,
        file_type,
    });
    fx.engine
        .push(EngineEffect::PutInode(e.parent, e.parent_inode.clone()));
}

fn removal_effects(fx: &mut Effects, e: &Removal) {
    fx.engine.push(EngineEffect::DeleteDirent {
        parent: e.parent,
        name: e.name.clone(),
    });
    fx.engine.push(EngineEffect::DeleteInode(e.victim));
    fx.engine
        .push(EngineEffect::PutInode(e.parent, e.parent_inode.clone()));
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
        file_type: e.entry_type,
    });
    fx.engine
        .push(EngineEffect::PutInode(e.moved, e.moved_inode.clone()));
    fx.engine
        .push(EngineEffect::PutInode(e.src_dir, e.src_dir_inode.clone()));
    if let Some(inode) = &e.dst_dir_inode {
        fx.engine
            .push(EngineEffect::PutInode(e.dst_dir, inode.clone()));
    }
    if let Some(replaced) = e.replaced {
        fx.engine.push(EngineEffect::DeleteInode(replaced));
        if e.entry_type == FILE_TYPE_REGULAR {
            fx.data.push(DataEffect::Remove(replaced));
        }
    }
}

#[cfg(test)]
mod tests {
    use nerofs_core::rand::{Rng, SeededRng};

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

    fn new_entry() -> NewEntry {
        NewEntry {
            parent: id(1),
            name: b"a".to_vec(),
            child: id(2),
            child_inode: vec![0xAA, 0xBB],
            parent_inode: vec![0xCC],
        }
    }

    fn removal() -> Removal {
        Removal {
            parent: id(1),
            name: b"a".to_vec(),
            victim: id(2),
            parent_inode: vec![0xCC],
        }
    }

    fn rename_cross_replacing_file() -> Rename {
        Rename {
            src_dir: id(1),
            src_name: b"a".to_vec(),
            dst_dir: id(3),
            dst_name: b"bc".to_vec(),
            moved: id(2),
            moved_inode: vec![0xAA],
            src_dir_inode: vec![0xBB],
            dst_dir_inode: Some(vec![0xCC]),
            replaced: Some(id(4)),
            entry_type: FILE_TYPE_REGULAR,
        }
    }

    fn rename_same_dir() -> Rename {
        Rename {
            src_dir: id(1),
            src_name: b"a".to_vec(),
            dst_dir: id(1),
            dst_name: b"b".to_vec(),
            moved: id(2),
            moved_inode: vec![0xAA],
            src_dir_inode: vec![0xBB],
            dst_dir_inode: None,
            replaced: None,
            entry_type: FILE_TYPE_DIRECTORY,
        }
    }

    fn write_rec() -> Write {
        Write {
            id: id(2),
            offset: 0x100,
            inode: vec![0xAA],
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
                    dataset: DatasetId::from_bytes([0x11; 16]),
                    stamp: [0x22; STAMP_LEN],
                    root_inode: vec![0xAA, 0xBB],
                    limit: 1025,
                },
                KIND_INIT,
                cat(&[
                    &[1],
                    &[0x11; 16],
                    &[0x22; 26],
                    &[0, 2, 0xAA, 0xBB],
                    &[0, 0, 0, 0, 0, 0, 4, 1],
                ]),
            ),
            (
                Record::Alloc { limit: 0x0400 },
                KIND_ALLOC,
                cat(&[&[1], &[0, 0, 0, 0, 0, 0, 4, 0]]),
            ),
            (
                Record::Create(new_entry()),
                KIND_CREATE,
                cat(&[
                    &[1],
                    ID1,
                    &[1, b'a'],
                    ID2,
                    &[0, 2, 0xAA, 0xBB],
                    &[0, 1, 0xCC],
                ]),
            ),
            (
                Record::Mkdir(new_entry()),
                KIND_MKDIR,
                cat(&[
                    &[1],
                    ID1,
                    &[1, b'a'],
                    ID2,
                    &[0, 2, 0xAA, 0xBB],
                    &[0, 1, 0xCC],
                ]),
            ),
            (
                Record::Unlink(removal()),
                KIND_UNLINK,
                cat(&[&[1], ID1, &[1, b'a'], ID2, &[0, 1, 0xCC]]),
            ),
            (
                Record::Rmdir(removal()),
                KIND_RMDIR,
                cat(&[&[1], ID1, &[1, b'a'], ID2, &[0, 1, 0xCC]]),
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
                    &[0, 1, 0xAA],
                    &[0, 1, 0xBB],
                    &[0],
                    &[0, 1, 0xCC],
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
                    &[0, 1, 0xAA],
                    &[0, 1, 0xBB],
                    &[1],
                    ZERO8,
                    &[2],
                ]),
            ),
            (
                Record::Setattr(Setattr {
                    id: id(2),
                    inode: vec![0xAA],
                    size: Some(0x10),
                }),
                KIND_SETATTR,
                cat(&[&[1], ID2, &[0, 1, 0xAA], &[1], &[0, 0, 0, 0, 0, 0, 0, 0x10]]),
            ),
            (
                Record::Setattr(Setattr {
                    id: id(2),
                    inode: vec![0xAA],
                    size: None,
                }),
                KIND_SETATTR,
                cat(&[&[1], ID2, &[0, 1, 0xAA], &[0]]),
            ),
            (
                Record::Write(write_rec()),
                KIND_WRITE,
                cat(&[
                    &[1],
                    ID2,
                    &[0, 0, 0, 0, 0, 0, 1, 0],
                    &[0, 1, 0xAA],
                    &[0, 0, 0, 3, 1, 2, 3],
                ]),
            ),
        ]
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
        let create = |p: &[u8], c: &[u8]| cat(&[&[1], p, &[1, b'a'], c, &[0, 0], &[0, 0]]);
        assert!(decode(KIND_CREATE, &create(ID1, ID2)).is_ok());
        assert_eq!(
            err_kind(KIND_CREATE, &create(ZERO8, ID2)),
            ErrorKind::Corrupt
        );
        assert_eq!(
            err_kind(KIND_CREATE, &create(ID1, ZERO8)),
            ErrorKind::Corrupt
        );
        let unlink = cat(&[&[1], ID1, &[1, b'a'], ZERO8, &[0, 0]]);
        assert_eq!(err_kind(KIND_UNLINK, &unlink), ErrorKind::Corrupt);
        let setattr = cat(&[&[1], ZERO8, &[0, 0], &[0]]);
        assert_eq!(err_kind(KIND_SETATTR, &setattr), ErrorKind::Corrupt);
        let write = cat(&[&[1], ZERO8, ZERO8, &[0, 0], &[0, 0, 0, 0]]);
        assert_eq!(err_kind(KIND_WRITE, &write), ErrorKind::Corrupt);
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
    fn bad_names_are_corrupt() {
        let create = |name: &[u8]| {
            let mut v = cat(&[&[1], ID1]);
            v.push(u8::try_from(name.len()).unwrap());
            v.extend_from_slice(name);
            v.extend_from_slice(&cat(&[ID2, &[0, 0], &[0, 0]]));
            v
        };
        assert!(decode(KIND_CREATE, &create(b"ok")).is_ok());
        assert!(decode(KIND_CREATE, &create(&[b'x'; 255])).is_ok());
        assert_eq!(err_kind(KIND_CREATE, &create(b"")), ErrorKind::Corrupt);
        assert_eq!(err_kind(KIND_CREATE, &create(b"a\0b")), ErrorKind::Corrupt);
        assert_eq!(err_kind(KIND_CREATE, &create(b"a/b")), ErrorKind::Corrupt);
        assert_eq!(err_kind(KIND_CREATE, &create(b"/")), ErrorKind::Corrupt);
        let unlink = cat(&[&[1], ID1, &[1, b'/'], ID2, &[0, 0]]);
        assert_eq!(err_kind(KIND_UNLINK, &unlink), ErrorKind::Corrupt);
        // First byte of the RENAME destination name (offset 1 + 8 + 2 + 8 + 1).
        let mut rename = all_golden().remove(G_RENAME_CROSS).2;
        assert_eq!(rename[20], b'b');
        rename[20] = 0;
        assert_eq!(err_kind(KIND_RENAME, &rename), ErrorKind::Corrupt);
        rename[20] = b'/';
        assert_eq!(err_kind(KIND_RENAME, &rename), ErrorKind::Corrupt);
    }

    #[test]
    fn lengths_beyond_the_remaining_input_are_corrupt() {
        let v = cat(&[&[1], ID1, &[255, b'a']]);
        assert_eq!(err_kind(KIND_CREATE, &v), ErrorKind::Corrupt);
        let v = cat(&[&[1], ID2, &[0xFF, 0xFF, 1, 2]]);
        assert_eq!(err_kind(KIND_SETATTR, &v), ErrorKind::Corrupt);
        let v = cat(&[&[1], ID2, ZERO8, &[0, 0], &[0x00, 0x7F, 0xFF, 0xFF, 1]]);
        assert_eq!(err_kind(KIND_WRITE, &v), ErrorKind::Corrupt);
        let v = cat(&[&[1], ID2, ZERO8, &[0, 0], &[0xFF, 0xFF, 0xFF, 0xFF, 1]]);
        assert_eq!(err_kind(KIND_WRITE, &v), ErrorKind::Corrupt);
    }

    fn write_payload(offset: u64, len: u32, data: &[u8]) -> Vec<u8> {
        cat(&[
            &[1],
            ID2,
            &offset.to_be_bytes(),
            &[0, 0],
            &len.to_be_bytes(),
            data,
        ])
    }

    #[test]
    fn write_limits() {
        let max = u32::try_from(MAX_IO).unwrap();
        let ok = vec![7u8; MAX_IO];
        let r = decode(KIND_WRITE, &write_payload(0, max, &ok)).unwrap();
        assert!(matches!(&r, Record::Write(w) if w.data.len() == MAX_IO));
        let (k, again) = encode(&r).unwrap();
        assert_eq!(k, KIND_WRITE);
        assert_eq!(again, write_payload(0, max, &ok));
        let big = vec![7u8; MAX_IO + 1];
        assert_eq!(
            err_kind(KIND_WRITE, &write_payload(0, max + 1, &big)),
            ErrorKind::Corrupt
        );
        assert_eq!(
            err_kind(KIND_WRITE, &write_payload(0, max + 1, &[])),
            ErrorKind::Corrupt
        );
        // offset + len boundaries.
        assert!(decode(KIND_WRITE, &write_payload(MAX_FILE_SIZE - 3, 3, &[1, 2, 3])).is_ok());
        assert_eq!(
            err_kind(KIND_WRITE, &write_payload(MAX_FILE_SIZE - 2, 3, &[1, 2, 3])),
            ErrorKind::Corrupt
        );
        assert_eq!(
            err_kind(KIND_WRITE, &write_payload(u64::MAX, 1, &[1])),
            ErrorKind::Corrupt
        );
        assert!(decode(KIND_WRITE, &write_payload(MAX_FILE_SIZE, 0, &[])).is_ok());
    }

    #[test]
    fn rename_flag_and_type_are_checked() {
        let same = all_golden().remove(G_RENAME_SAME).2;
        // Flag byte: 1 + 8 + 2 + 8 + 2 + 8 + 3 + 3 = 35.
        assert_eq!(same[35], 1);
        for flag in [2u8, 3, 255] {
            let mut b = same.clone();
            b[35] = flag;
            assert_eq!(err_kind(KIND_RENAME, &b), ErrorKind::Corrupt);
        }
        for t in [0u8, 3, 255] {
            let mut b = same.clone();
            let last = b.len() - 1;
            b[last] = t;
            assert_eq!(err_kind(KIND_RENAME, &b), ErrorKind::Corrupt);
        }
        // Flag 0 promises a destination inode that is not there.
        let mut b = same;
        b[35] = 0;
        assert_eq!(err_kind(KIND_RENAME, &b), ErrorKind::Corrupt);
    }

    #[test]
    fn setattr_flags_and_size() {
        let mk = |flags: u8, size: &[u8]| cat(&[&[1], ID2, &[0, 0], &[flags], size]);
        assert!(decode(KIND_SETATTR, &mk(1, &[0, 0, 0, 0, 0, 0, 0, 5])).is_ok());
        assert!(decode(KIND_SETATTR, &mk(0, &[])).is_ok());
        for flags in [2u8, 3, 0x80, 0xFF] {
            assert_eq!(
                err_kind(KIND_SETATTR, &mk(flags, &[0, 0, 0, 0, 0, 0, 0, 5])),
                ErrorKind::Corrupt
            );
        }
        // Size flag set but size absent.
        assert_eq!(err_kind(KIND_SETATTR, &mk(1, &[])), ErrorKind::Corrupt);
        assert_eq!(
            err_kind(KIND_SETATTR, &mk(1, &(MAX_FILE_SIZE + 1).to_be_bytes())),
            ErrorKind::Corrupt
        );
        assert!(decode(KIND_SETATTR, &mk(1, &MAX_FILE_SIZE.to_be_bytes())).is_ok());
    }

    #[test]
    fn encode_refuses_what_decode_would_refuse() {
        let mut e = new_entry();
        for bad in [&b""[..], b"a/b", b"a\0", &[b'x'; 256]] {
            e.name = bad.to_vec();
            assert_eq!(
                encode(&Record::Create(e.clone())).unwrap_err().kind(),
                ErrorKind::InvalidArgument
            );
        }
        let mut e = new_entry();
        e.child_inode = vec![0; 65536];
        assert_eq!(
            encode(&Record::Mkdir(e)).unwrap_err().kind(),
            ErrorKind::InvalidArgument
        );
        let mut w = write_rec();
        w.data = vec![0; MAX_IO + 1];
        assert!(encode(&Record::Write(w)).is_err());
        let mut w = write_rec();
        w.offset = MAX_FILE_SIZE;
        assert!(encode(&Record::Write(w)).is_err());
        let s = Setattr {
            id: id(2),
            inode: vec![],
            size: Some(MAX_FILE_SIZE + 1),
        };
        assert!(encode(&Record::Setattr(s)).is_err());
        let mut r = rename_same_dir();
        r.entry_type = 0;
        assert!(encode(&Record::Rename(r)).is_err());
        // A 65 535-byte inode is the largest that fits.
        let mut e = new_entry();
        e.child_inode = vec![0; 65535];
        let (k, p) = encode(&Record::Create(e.clone())).unwrap();
        assert_eq!(decode(k, &p).unwrap(), Record::Create(e));
    }

    // ----- effects -----

    fn inode_put(n: u64, b: &[u8]) -> EngineEffect {
        EngineEffect::PutInode(id(n), b.to_vec())
    }

    #[test]
    fn effects_init() {
        let rec = all_golden().remove(0).0;
        let fx = effects(&rec);
        let mut format = vec![0x22; 26];
        format.extend_from_slice(&[0x11; 16]);
        assert_eq!(
            fx.engine,
            vec![
                EngineEffect::PutFormat(format),
                inode_put(1, &[0xAA, 0xBB]),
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
        let fx = effects(&Record::Create(new_entry()));
        assert_eq!(
            fx.engine,
            vec![
                inode_put(2, &[0xAA, 0xBB]),
                dirent(1),
                inode_put(1, &[0xCC])
            ]
        );
        assert_eq!(fx.data, vec![DataEffect::CreateEmpty(id(2))]);
        let fx = effects(&Record::Mkdir(new_entry()));
        assert_eq!(
            fx.engine,
            vec![
                inode_put(2, &[0xAA, 0xBB]),
                dirent(2),
                inode_put(1, &[0xCC])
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
            inode_put(1, &[0xCC]),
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
                inode_put(2, &[0xAA]),
                inode_put(1, &[0xBB]),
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
                inode_put(2, &[0xAA]),
                inode_put(1, &[0xBB]),
                inode_put(3, &[0xCC]),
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
            inode: vec![0xAA],
            size: Some(16),
        }));
        assert_eq!(fx.engine, vec![inode_put(2, &[0xAA])]);
        assert_eq!(fx.data, vec![DataEffect::Truncate(id(2), 16)]);
        let fx = effects(&Record::Setattr(Setattr {
            id: id(2),
            inode: vec![0xAA],
            size: None,
        }));
        assert_eq!(fx.engine, vec![inode_put(2, &[0xAA])]);
        assert!(fx.data.is_empty());
        let fx = effects(&Record::Write(write_rec()));
        assert_eq!(fx.engine, vec![inode_put(2, &[0xAA])]);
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
        // The structured prefixes make some random payloads valid (for example ALLOC).
        assert!(accepted > 0, "the loop never reached a valid record");
    }
}
