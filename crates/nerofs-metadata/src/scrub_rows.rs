// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Mohamed-DN and NeroFS contributors
// Additional permission under AGPL-3.0 section 7: NeroFS Plugin Exception 1.0 (LICENSE-EXCEPTION.md)

//! Rows of scrub state and findings, prefix `B` (`plan/phase-2/WP-2.5b.md` §6.5).
//!
//! - `B ‖ 0x00 ‖ target`: cursor and pass state of one target ([`ScrubStateRow`]).
//! - `B ‖ 0x01 ‖ target ‖ item`: one finding ([`FindingRow`]).
//! - `B ‖ 0x02`: whether automatic repair is paused, and how many findings did not fit
//!   ([`RepairStateRow`]).
//! - `B ‖ 0x03`: since when the dataset is checked, and when something was last repaired
//!   ([`WatchRow`]).
//!
//! Losing these rows costs a repeated scan and never any data, so they need no incompat bit. They
//! hold ids, addresses and times only: no names and no content.

use std::ops::Bound;

use nerofs_core::id::{ChunkAddress, InodeId, Lsn};
use nerofs_core::time::Timestamp;
use nerofs_core::{Error, ErrorKind, Result};

use crate::schema::Reader;

/// Key prefix of scrub state and findings.
pub const PREFIX_SCRUB: u8 = b'B';
/// Most findings kept per dataset. Further ones are only counted.
pub const MAX_FINDINGS: usize = 65_536;

const SUB_STATE: u8 = 0;
const SUB_FINDING: u8 = 1;
const SUB_REPAIR: u8 = 2;
const SUB_WATCH: u8 = 3;
const ROW_VERSION: u8 = 1;

fn corrupt(what: &'static str) -> Error {
    Error::new(ErrorKind::Corrupt, what)
}

macro_rules! byte_enum {
    ($(#[$m:meta])* $name:ident, $what:literal { $($(#[$vm:meta])* $v:ident = $n:literal),+ $(,)? }) => {
        $(#[$m])*
        #[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
        #[repr(u8)]
        pub enum $name { $($(#[$vm])* $v = $n),+ }

        impl $name {
            /// Every value, in order.
            pub const ALL: &'static [Self] = &[$(Self::$v),+];

            /// The stored byte.
            #[must_use]
            pub const fn as_u8(self) -> u8 {
                self as u8
            }

            fn from_u8(v: u8) -> Result<Self> {
                match v {
                    $($n => Ok(Self::$v),)+
                    _ => Err(corrupt($what)),
                }
            }
        }
    };
}

byte_enum! {
    /// What a scrub pass covers.
    ScrubTarget, "unknown scrub target" {
        /// Local packs: framing and the BLAKE3 of every envelope.
        LocalPacks = 1,
        /// Remote objects: listing, `HEAD`, size, ETag and footer.
        RemoteShallow = 2,
        /// Remote objects: full read and the BLAKE3 of every envelope.
        RemoteDeep = 3,
        /// Chunk manifests and remote catalog rows.
        Manifests = 4,
        /// Live journal segments.
        Journal = 5,
        /// The metadata engine's file.
        Metadata = 6,
        /// The casefold name index.
        NameIndex = 7,
    }
}

byte_enum! {
    /// What a finding says about its item.
    FindingClass, "unknown finding class" {
        /// Two reads failed in the same way.
        Damaged = 1,
        /// Two reads differed: suspect memory, cable or controller. Never repaired.
        Unstable = 2,
        /// The item could not be judged.
        Inconclusive = 3,
        /// A chunk that a manifest refers to is in no tier.
        MissingChunk = 4,
        /// The metadata engine fell back to an older commit when it opened.
        RolledBack = 5,
    }
}

byte_enum! {
    /// What became of a finding.
    FindingState, "unknown finding state" {
        /// Not dealt with yet, or it could not be decided.
        Open = 1,
        /// Repaired.
        Repaired = 2,
        /// No verified copy exists, or the item is one that repair never touches.
        Unrepairable = 3,
    }
}

byte_enum! {
    /// How a finding was repaired.
    RepairAction, "unknown repair action" {
        /// Not repaired.
        None = 0,
        /// The live chunks were copied to another local pack from verified copies.
        LocalCopy = 1,
        /// A replacement object was uploaded from verified copies.
        RemoteCopy = 2,
        /// The catalog row was rebuilt from its remote object, or dropped because every live chunk
        /// is in another remote pack.
        CatalogRow = 3,
        /// The index was rebuilt from the directory entries.
        IndexRebuild = 4,
        /// The segment was retired after a checkpoint.
        SegmentRetired = 5,
        /// The journal brought back what the lost commit held.
        Replayed = 6,
    }
}

/// The item a finding is about.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum FindingItem {
    /// A pack or remote object as a whole.
    Pack(u64),
    /// One envelope of a pack or remote object.
    Chunk(u64, ChunkAddress),
    /// The manifest of a file.
    Manifest(InodeId),
    /// The catalog row of a remote pack.
    CatalogRow(u64),
    /// The journal segment that starts at this LSN.
    Segment(Lsn),
    /// The block of the metadata file at this byte offset.
    Block(u64),
    /// The casefold name index as a whole.
    NameIndex,
    /// The metadata file as a whole.
    MetadataFile,
    /// The manifest of a file as it was at this snapshot (`WP-2.5c`).
    SnapshotManifest(u64, InodeId),
}

impl FindingItem {
    fn encode_into(self, out: &mut Vec<u8>) {
        let (kind, id) = match self {
            Self::Pack(id) => (1, Some(id)),
            Self::Chunk(id, _) => (2, Some(id)),
            Self::Manifest(ino) => (3, Some(ino.get())),
            Self::CatalogRow(id) => (4, Some(id)),
            Self::Segment(lsn) => (5, Some(lsn.get())),
            Self::Block(offset) => (6, Some(offset)),
            Self::NameIndex => (7, None),
            Self::MetadataFile => (8, None),
            Self::SnapshotManifest(id, _) => (9, Some(id)),
        };
        out.push(kind);
        if let Some(id) = id {
            out.extend_from_slice(&id.to_be_bytes());
        }
        if let Self::Chunk(_, address) = self {
            out.extend_from_slice(address.as_bytes());
        }
        if let Self::SnapshotManifest(_, ino) = self {
            out.extend_from_slice(&ino.get().to_be_bytes());
        }
    }

    fn decode(r: &mut Reader<'_>) -> Result<Self> {
        let inode = |raw| InodeId::new(raw).ok_or_else(|| corrupt("finding holds inode id 0"));
        Ok(match r.u8()? {
            1 => Self::Pack(r.u64()?),
            2 => {
                let id = r.u64()?;
                Self::Chunk(id, ChunkAddress::from_bytes(r.take::<32>()?))
            }
            3 => Self::Manifest(inode(r.u64()?)?),
            4 => Self::CatalogRow(r.u64()?),
            5 => Self::Segment(Lsn::new(r.u64()?)),
            6 => Self::Block(r.u64()?),
            7 => Self::NameIndex,
            8 => Self::MetadataFile,
            9 => Self::SnapshotManifest(r.u64()?, inode(r.u64()?)?),
            _ => return Err(corrupt("unknown finding item")),
        })
    }
}

/// Identity of a finding, and its key.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct FindingId {
    /// The pass that found it.
    pub target: ScrubTarget,
    /// The damaged item.
    pub item: FindingItem,
}

/// Any key under [`PREFIX_SCRUB`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum ScrubKey {
    /// State of one target.
    State(ScrubTarget),
    /// One finding.
    Finding(FindingId),
    /// Repair state of the dataset.
    Repair,
    /// Times for the alerts.
    Watch,
}

impl ScrubKey {
    /// The metadata key.
    #[must_use]
    pub fn encode(self) -> Vec<u8> {
        let mut out = vec![PREFIX_SCRUB];
        match self {
            Self::State(target) => out.extend_from_slice(&[SUB_STATE, target.as_u8()]),
            Self::Finding(id) => {
                out.extend_from_slice(&[SUB_FINDING, id.target.as_u8()]);
                id.item.encode_into(&mut out);
            }
            Self::Repair => out.push(SUB_REPAIR),
            Self::Watch => out.push(SUB_WATCH),
        }
        out
    }

    /// Parses a key strictly.
    ///
    /// # Errors
    ///
    /// [`ErrorKind::Corrupt`] for anything [`Self::encode`] does not produce.
    pub fn decode(key: &[u8]) -> Result<Self> {
        let mut r = Reader::new(key, "scrub key is too short");
        if r.u8()? != PREFIX_SCRUB {
            return Err(corrupt("scrub key has wrong prefix"));
        }
        let parsed = match r.u8()? {
            SUB_STATE => Self::State(ScrubTarget::from_u8(r.u8()?)?),
            SUB_FINDING => Self::Finding(FindingId {
                target: ScrubTarget::from_u8(r.u8()?)?,
                item: FindingItem::decode(&mut r)?,
            }),
            SUB_REPAIR => Self::Repair,
            SUB_WATCH => Self::Watch,
            _ => return Err(corrupt("unknown scrub key")),
        };
        end(&r)?;
        Ok(parsed)
    }
}

/// Key range covering every scrub row.
#[must_use]
pub fn scrub_range() -> (Bound<Vec<u8>>, Bound<Vec<u8>>) {
    (
        Bound::Included(vec![PREFIX_SCRUB]),
        Bound::Excluded(vec![PREFIX_SCRUB + 1]),
    )
}

/// Where an unfinished pass goes on.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StoredCursor {
    /// Pack passes.
    Packs {
        /// Next pack id.
        next_pack_id: u64,
        /// Next item inside that pack.
        next_item: u64,
        /// Last pack id of the pass.
        last_pack_id: u64,
    },
    /// Passes in key or byte order: an inode id or a file offset.
    Offset(u64),
    /// The catalog rows, which follow the manifests in one pass.
    CatalogRow(u64),
    /// The inodes, which come last in that pass: a file without a manifest has no row to check.
    Inode(u64),
}

/// State of one target.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct ScrubStateRow {
    /// Where the unfinished pass goes on; `None` between passes.
    pub cursor: Option<StoredCursor>,
    /// Start of the unfinished pass, or of the last one.
    pub started: Option<Timestamp>,
    /// End of the last complete pass.
    pub completed: Option<Timestamp>,
    /// What the pass has seen so far, as the scrubber defines it.
    pub flags: u8,
    /// Repairs since the pass started.
    pub repairs: u32,
}

/// One stored finding.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FindingRow {
    /// Verdict.
    pub class: FindingClass,
    /// State.
    pub state: FindingState,
    /// How it was repaired.
    pub action: RepairAction,
    /// Repair attempts.
    pub attempts: u32,
    /// When it was first seen.
    pub first_seen: Timestamp,
    /// When it was last seen, or repaired.
    pub last_seen: Timestamp,
}

/// Repair state of the dataset.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct RepairStateRow {
    /// Automatic repair waits for an operator.
    pub paused: bool,
    /// Findings that were dropped because [`MAX_FINDINGS`] were stored.
    pub overflow: u64,
}

/// Times that outlive the findings they come from.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct WatchRow {
    /// Since when the dataset is checked by itself; `None` while it is not.
    pub enabled_since: Option<Timestamp>,
    /// When something was last repaired.
    pub last_repaired: Option<Timestamp>,
}

fn end(r: &Reader<'_>) -> Result<()> {
    if r.rest.is_empty() {
        Ok(())
    } else {
        Err(corrupt("scrub row has trailing bytes"))
    }
}

fn version(r: &mut Reader<'_>) -> Result<()> {
    match r.u8()? {
        ROW_VERSION => Ok(()),
        v => Err(Error::new(
            ErrorKind::UnsupportedFormat,
            format!("unsupported scrub row version {v}"),
        )),
    }
}

fn flag(r: &mut Reader<'_>) -> Result<bool> {
    match r.u8()? {
        0 => Ok(false),
        1 => Ok(true),
        _ => Err(corrupt("scrub row flag is neither 0 nor 1")),
    }
}

fn put_time(out: &mut Vec<u8>, t: Timestamp) {
    out.extend_from_slice(&t.secs().to_be_bytes());
    out.extend_from_slice(&t.subsec_nanos().to_be_bytes());
}

fn time(r: &mut Reader<'_>) -> Result<Timestamp> {
    let secs = i64::from_be_bytes(r.take::<8>()?);
    Timestamp::new(secs, r.u32()?).ok_or_else(|| corrupt("scrub row time is out of range"))
}

fn put_opt_time(out: &mut Vec<u8>, t: Option<Timestamp>) {
    out.push(u8::from(t.is_some()));
    if let Some(t) = t {
        put_time(out, t);
    }
}

fn opt_time(r: &mut Reader<'_>) -> Result<Option<Timestamp>> {
    flag(r)?.then(|| time(r)).transpose()
}

impl ScrubStateRow {
    /// The stored bytes.
    #[must_use]
    pub fn encode(&self) -> Vec<u8> {
        let mut out = vec![ROW_VERSION, self.flags];
        out.extend_from_slice(&self.repairs.to_be_bytes());
        put_opt_time(&mut out, self.started);
        put_opt_time(&mut out, self.completed);
        match self.cursor {
            None => out.push(0),
            Some(StoredCursor::Packs {
                next_pack_id,
                next_item,
                last_pack_id,
            }) => {
                out.push(1);
                for v in [next_pack_id, next_item, last_pack_id] {
                    out.extend_from_slice(&v.to_be_bytes());
                }
            }
            Some(StoredCursor::Offset(v)) => {
                out.push(2);
                out.extend_from_slice(&v.to_be_bytes());
            }
            Some(StoredCursor::CatalogRow(v)) => {
                out.push(3);
                out.extend_from_slice(&v.to_be_bytes());
            }
            Some(StoredCursor::Inode(v)) => {
                out.push(4);
                out.extend_from_slice(&v.to_be_bytes());
            }
        }
        out
    }

    /// Decodes strictly.
    ///
    /// # Errors
    ///
    /// [`ErrorKind::UnsupportedFormat`] for another version, [`ErrorKind::Corrupt`] otherwise.
    pub fn decode(bytes: &[u8]) -> Result<Self> {
        let mut r = Reader::new(bytes, "scrub state row truncated");
        version(&mut r)?;
        let flags = r.u8()?;
        let repairs = r.u32()?;
        let started = opt_time(&mut r)?;
        let completed = opt_time(&mut r)?;
        let cursor = match r.u8()? {
            0 => None,
            1 => Some(StoredCursor::Packs {
                next_pack_id: r.u64()?,
                next_item: r.u64()?,
                last_pack_id: r.u64()?,
            }),
            2 => Some(StoredCursor::Offset(r.u64()?)),
            3 => Some(StoredCursor::CatalogRow(r.u64()?)),
            4 => Some(StoredCursor::Inode(r.u64()?)),
            _ => return Err(corrupt("unknown scrub cursor")),
        };
        end(&r)?;
        Ok(Self {
            cursor,
            started,
            completed,
            flags,
            repairs,
        })
    }
}

impl FindingRow {
    /// The stored bytes.
    #[must_use]
    pub fn encode(&self) -> Vec<u8> {
        let mut out = vec![
            ROW_VERSION,
            self.class.as_u8(),
            self.state.as_u8(),
            self.action.as_u8(),
        ];
        out.extend_from_slice(&self.attempts.to_be_bytes());
        put_time(&mut out, self.first_seen);
        put_time(&mut out, self.last_seen);
        out
    }

    /// Decodes strictly.
    ///
    /// # Errors
    ///
    /// As [`ScrubStateRow::decode`].
    pub fn decode(bytes: &[u8]) -> Result<Self> {
        let mut r = Reader::new(bytes, "finding row truncated");
        version(&mut r)?;
        let row = Self {
            class: FindingClass::from_u8(r.u8()?)?,
            state: FindingState::from_u8(r.u8()?)?,
            action: RepairAction::from_u8(r.u8()?)?,
            attempts: r.u32()?,
            first_seen: time(&mut r)?,
            last_seen: time(&mut r)?,
        };
        end(&r)?;
        Ok(row)
    }
}

impl RepairStateRow {
    /// The stored bytes.
    #[must_use]
    pub fn encode(&self) -> Vec<u8> {
        let mut out = vec![ROW_VERSION, u8::from(self.paused)];
        out.extend_from_slice(&self.overflow.to_be_bytes());
        out
    }

    /// Decodes strictly.
    ///
    /// # Errors
    ///
    /// As [`ScrubStateRow::decode`].
    pub fn decode(bytes: &[u8]) -> Result<Self> {
        let mut r = Reader::new(bytes, "repair state row truncated");
        version(&mut r)?;
        let row = Self {
            paused: flag(&mut r)?,
            overflow: r.u64()?,
        };
        end(&r)?;
        Ok(row)
    }
}

impl WatchRow {
    /// The stored bytes.
    #[must_use]
    pub fn encode(&self) -> Vec<u8> {
        let mut out = vec![ROW_VERSION];
        put_opt_time(&mut out, self.enabled_since);
        put_opt_time(&mut out, self.last_repaired);
        out
    }

    /// Decodes strictly.
    ///
    /// # Errors
    ///
    /// As [`ScrubStateRow::decode`].
    pub fn decode(bytes: &[u8]) -> Result<Self> {
        let mut r = Reader::new(bytes, "scrub watch row truncated");
        version(&mut r)?;
        let row = Self {
            enabled_since: opt_time(&mut r)?,
            last_repaired: opt_time(&mut r)?,
        };
        end(&r)?;
        Ok(row)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn items() -> Vec<FindingItem> {
        vec![
            FindingItem::Pack(7),
            FindingItem::Chunk(7, ChunkAddress::from_bytes([0xAB; 32])),
            FindingItem::Manifest(InodeId::new(9).unwrap()),
            FindingItem::CatalogRow(u64::MAX),
            FindingItem::Segment(Lsn::new(3)),
            FindingItem::Block(8192),
            FindingItem::NameIndex,
            FindingItem::MetadataFile,
            FindingItem::SnapshotManifest(5, InodeId::new(9).unwrap()),
        ]
    }

    /// Every strict prefix and every extension must be refused.
    fn strict<T: std::fmt::Debug>(bytes: &[u8], decode: impl Fn(&[u8]) -> Result<T>) {
        for n in 0..bytes.len() {
            decode(&bytes[..n]).unwrap_err();
        }
        let mut longer = bytes.to_vec();
        longer.push(0);
        decode(&longer).unwrap_err();
    }

    #[test]
    fn keys_round_trip_strictly_and_stay_in_range() {
        let mut keys = vec![ScrubKey::Repair, ScrubKey::Watch];
        for &target in ScrubTarget::ALL {
            keys.push(ScrubKey::State(target));
            keys.extend(
                items()
                    .into_iter()
                    .map(|item| ScrubKey::Finding(FindingId { target, item })),
            );
        }
        let range = scrub_range();
        let mut seen = std::collections::BTreeSet::new();
        for key in keys {
            let raw = key.encode();
            assert_eq!(ScrubKey::decode(&raw).unwrap(), key);
            assert!(std::ops::RangeBounds::contains(&range, &raw));
            strict(&raw, ScrubKey::decode);
            assert!(seen.insert(raw), "{key:?} shares its key");
        }
    }

    #[test]
    fn frozen_layout() {
        let id = FindingId {
            target: ScrubTarget::LocalPacks,
            item: FindingItem::Pack(0x0102),
        };
        assert_eq!(
            ScrubKey::Finding(id).encode(),
            [b'B', 1, 1, 1, 0, 0, 0, 0, 0, 0, 1, 2]
        );
        let row = FindingRow {
            class: FindingClass::Damaged,
            state: FindingState::Open,
            action: RepairAction::None,
            attempts: 1,
            first_seen: Timestamp::UNIX_EPOCH,
            last_seen: Timestamp::new(1, 2).unwrap(),
        };
        let mut want = vec![1, 1, 1, 0, 0, 0, 0, 1];
        want.extend([0; 12]);
        want.extend([0, 0, 0, 0, 0, 0, 0, 1, 0, 0, 0, 2]);
        assert_eq!(row.encode(), want);
        assert_eq!(
            RepairStateRow {
                paused: true,
                overflow: 5
            }
            .encode(),
            [1, 1, 0, 0, 0, 0, 0, 0, 0, 5]
        );
    }

    #[test]
    fn rows_round_trip_strictly() {
        let t = Timestamp::new(-5, 999_999_999).unwrap();
        for cursor in [
            None,
            Some(StoredCursor::Packs {
                next_pack_id: 1,
                next_item: 2,
                last_pack_id: 3,
            }),
            Some(StoredCursor::Offset(4096)),
            Some(StoredCursor::CatalogRow(6)),
            Some(StoredCursor::Inode(7)),
        ] {
            for started in [None, Some(t)] {
                let row = ScrubStateRow {
                    cursor,
                    started,
                    completed: started,
                    flags: 3,
                    repairs: 4,
                };
                let raw = row.encode();
                assert_eq!(ScrubStateRow::decode(&raw).unwrap(), row);
                strict(&raw, ScrubStateRow::decode);
            }
        }
        for &class in FindingClass::ALL {
            for &state in FindingState::ALL {
                for &action in RepairAction::ALL {
                    let row = FindingRow {
                        class,
                        state,
                        action,
                        attempts: 9,
                        first_seen: t,
                        last_seen: t,
                    };
                    let raw = row.encode();
                    assert_eq!(FindingRow::decode(&raw).unwrap(), row);
                    strict(&raw, FindingRow::decode);
                }
            }
        }
        for enabled_since in [None, Some(t)] {
            for last_repaired in [None, Some(t)] {
                let row = WatchRow {
                    enabled_since,
                    last_repaired,
                };
                let raw = row.encode();
                assert_eq!(WatchRow::decode(&raw).unwrap(), row);
                strict(&raw, WatchRow::decode);
            }
        }
        let mut newer = ScrubStateRow::default().encode();
        newer[0] = 2;
        assert_eq!(
            ScrubStateRow::decode(&newer).unwrap_err().kind(),
            ErrorKind::UnsupportedFormat
        );
    }
}
