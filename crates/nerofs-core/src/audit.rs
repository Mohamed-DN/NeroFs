// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Mohamed-DN and NeroFS contributors
// Additional permission under AGPL-3.0 section 7: NeroFS Plugin Exception 1.0 (LICENSE-EXCEPTION.md)

//! What the record of a dataset says about one event, and its bytes (`plan/phase-3/WP-3-AUDIT.md`).
//!
//! An event is a version, a kind, a time, and fields that each have a tag and a length. A reader passes over tags it does
//! not know, so a field can be added without a new version. Names of an encrypted dataset are sealed one by one.

use std::fmt;
use std::net::{IpAddr, Ipv6Addr};

use crate::crypto::keys::{RowKey, aead_open, aead_seal};
use crate::error::{Error, ErrorKind, Result};
use crate::id::{DatasetId, DomainId, InodeId, KeyEpoch};
use crate::rand::Rng;
use crate::time::Timestamp;

/// The version of the encoding.
pub const EVENT_VERSION: u8 = 1;
/// Longest path or name that is recorded. The end is kept, because the name is there.
pub const MAX_NAME: usize = 4096;
/// Longest text of an administrative change.
pub const MAX_TEXT: usize = 1024;

const HEAD: usize = 1 + 2 + 8 + 4;
const NONCE: usize = 24;
const GCM_TAG: usize = 16;
/// Sealed names are padded to a multiple of this, with their length before them.
const BUCKET: usize = 32;

macro_rules! kinds {
    ($($(#[$doc:meta])* $name:ident = $n:literal,)*) => {
        /// What happened. The numbers are on disk.
        #[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
        #[repr(u16)]
        pub enum EventKind { $($(#[$doc])* $name = $n,)* }

        impl EventKind {
            /// Every kind.
            pub const ALL: &'static [Self] = &[$(Self::$name),*];

            /// The kind with this number.
            #[must_use]
            pub const fn from_u16(n: u16) -> Option<Self> {
                match n { $($n => Some(Self::$name),)* _ => None }
            }
        }
    };
}

kinds! {
    /// A file was made.
    Created = 1,
    /// A folder was made.
    FolderCreated = 2,
    /// A symbolic link, a pipe, a socket or a device was made.
    SpecialCreated = 3,
    /// An existing file got another name.
    Linked = 4,
    /// A name was deleted; the last one takes the file with it.
    Deleted = 5,
    /// A folder was removed.
    FolderDeleted = 6,
    /// A name was changed or moved.
    Renamed = 7,
    /// Rights, owner or size were changed.
    Changed = 8,
    /// A file was written.
    Written = 9,
    /// An administrative change is about to start.
    AdminStarted = 32,
    /// An administrative change has ended.
    AdminEnded = 33,
    /// A file was read.
    Read = 64,
    /// Something was refused.
    Refused = 65,
    /// The record begins to be written.
    Started = 128,
    /// The record ends in order.
    Ended = 129,
    /// Nothing happened, and the record is still written.
    Quiet = 130,
    /// Events that are not in the record.
    Lost = 131,
    /// Old segments were removed.
    Retired = 132,
    /// Somebody read the record.
    RecordRead = 133,
}

/// A name or a path in an event.
#[derive(Clone, PartialEq, Eq)]
pub enum EventName {
    /// As it is. Not necessarily UTF-8, and not harmless on a terminal.
    Plain(Vec<u8>),
    /// Sealed under the audit key of an erase domain.
    Sealed {
        /// The domain.
        domain: DomainId,
        /// The epoch of its key.
        epoch: KeyEpoch,
        /// Nonce, ciphertext and tag.
        bytes: Vec<u8>,
    },
}

impl fmt::Debug for EventName {
    /// Without the name: it must not get into a log.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Plain(n) => write!(f, "Plain({} bytes)", n.len()),
            Self::Sealed { domain, epoch, .. } => {
                write!(f, "Sealed({domain:?}, {epoch:?})")
            }
        }
    }
}

/// Which name of an event is sealed: it goes into the associated data.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum NamePlace {
    /// The name, or the old one of a rename.
    First = 1,
    /// The new name of a rename.
    Second = 2,
}

/// Where a sealed name belongs. It opens nowhere else.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct NameContext {
    /// The dataset.
    pub dataset: DatasetId,
    /// Which of its records.
    pub stream: u64,
    /// The number of the event.
    pub event: u64,
    /// Which of its names.
    pub place: NamePlace,
}

impl NameContext {
    fn aad(&self, domain: DomainId, epoch: KeyEpoch) -> Vec<u8> {
        let mut out = b"nerofs-audit-name-v1".to_vec();
        out.extend_from_slice(&self.dataset.to_bytes());
        out.extend_from_slice(&self.stream.to_be_bytes());
        out.extend_from_slice(&self.event.to_be_bytes());
        out.push(self.place as u8);
        out.extend_from_slice(&domain.to_bytes());
        out.extend_from_slice(&epoch.to_be_bytes());
        out
    }
}

/// The last [`MAX_NAME`] bytes of a path.
#[must_use]
pub fn shortened(name: &[u8]) -> &[u8] {
    name.get(name.len().saturating_sub(MAX_NAME)..)
        .unwrap_or(name)
}

impl EventName {
    /// Seals `name` (see [`shortened`]) with `key`, the audit key of `domain` at `epoch`.
    ///
    /// # Errors
    ///
    /// The random source or the cipher fails.
    pub fn seal(
        name: &[u8],
        key: &RowKey,
        domain: DomainId,
        epoch: KeyEpoch,
        place: &NameContext,
        rng: &mut dyn Rng,
    ) -> Result<Self> {
        let name = shortened(name);
        let mut plain = zeroize::Zeroizing::new(Vec::with_capacity(
            (2 + name.len()).next_multiple_of(BUCKET),
        ));
        plain.extend_from_slice(&u16::try_from(name.len()).unwrap_or(u16::MAX).to_be_bytes());
        plain.extend_from_slice(name);
        let padded = plain.len().next_multiple_of(BUCKET);
        plain.resize(padded, 0);
        let mut nonce = [0u8; NONCE];
        rng.fill_bytes(&mut nonce)?;
        let (value_key, iv) = key.derive(&nonce)?;
        let mut bytes = nonce.to_vec();
        bytes.extend(aead_seal(
            &value_key,
            &iv,
            &place.aad(domain, epoch),
            &plain,
        )?);
        Ok(Self::Sealed {
            domain,
            epoch,
            bytes,
        })
    }

    /// The name. `key` gives the audit key of a domain at an epoch, or `None` if it is gone: then the name is gone too.
    ///
    /// # Errors
    ///
    /// [`ErrorKind::Corrupt`] if it does not open, and the errors of `key`.
    pub fn open<'k>(
        &self,
        place: &NameContext,
        key: impl FnOnce(DomainId, KeyEpoch) -> Result<Option<&'k RowKey>>,
    ) -> Result<Option<Vec<u8>>> {
        let (domain, epoch, sealed) = match self {
            Self::Plain(n) => return Ok(Some(n.clone())),
            Self::Sealed {
                domain,
                epoch,
                bytes,
            } => (*domain, *epoch, bytes),
        };
        let Some(key) = key(domain, epoch)? else {
            return Ok(None);
        };
        let broken = || Error::new(ErrorKind::Corrupt, "a sealed name of the record is damaged");
        let (nonce, rest) = sealed.split_first_chunk::<NONCE>().ok_or_else(broken)?;
        let (value_key, iv) = key.derive(nonce)?;
        let plain =
            zeroize::Zeroizing::new(aead_open(&value_key, &iv, &place.aad(domain, epoch), rest)?);
        let (len, rest) = plain.split_first_chunk::<2>().ok_or_else(broken)?;
        let name = rest
            .get(..usize::from(u16::from_be_bytes(*len)))
            .ok_or_else(broken)?;
        Ok(Some(name.to_vec()))
    }
}

/// One event. What is not known or does not apply is `None`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AuditEvent {
    /// What happened.
    pub kind: EventKind,
    /// When.
    pub at: Timestamp,
    /// The name of the export.
    pub export: Option<String>,
    /// The user whose rights counted.
    pub uid: Option<u32>,
    /// Their group.
    pub gid: Option<u32>,
    /// The user that the client named, if it was another.
    pub claimed_uid: Option<u32>,
    /// The address of the client.
    pub address: Option<IpAddr>,
    /// The device, or the person at another door, as whoever vouches for it says.
    pub caller: Option<String>,
    /// The file or folder.
    pub inode: Option<InodeId>,
    /// The folder it is in.
    pub folder: Option<InodeId>,
    /// The new folder of a rename.
    pub to_folder: Option<InodeId>,
    /// What a rename replaced.
    pub replaced: Option<InodeId>,
    /// The path, or only the name (see `partial`). The old one of a rename.
    pub name: Option<EventName>,
    /// The new path of a rename.
    pub to_name: Option<EventName>,
    /// The names are without the folders they are in.
    pub partial: bool,
    /// The rights that were set.
    pub mode: Option<u32>,
    /// The owner that was set.
    pub owner: Option<u32>,
    /// The group that was set.
    pub group: Option<u32>,
    /// The size that was set.
    pub size: Option<u64>,
    /// So many calls or events stand behind this one.
    pub count: Option<u64>,
    /// So many bytes were read or written.
    pub bytes: Option<u64>,
    /// When the first of them was, if `at` is the last.
    pub since: Option<Timestamp>,
    /// Why it was refused: the number of the protocol.
    pub reason: Option<u32>,
    /// The kind of what was refused or lost, or was counted together.
    pub what: Option<EventKind>,
    /// An administrative change in words. Never a name of a file in an encrypted dataset.
    pub text: Option<String>,
}

fn corrupt(what: &'static str) -> Error {
    Error::new(ErrorKind::Corrupt, what)
}

struct Writer(Vec<u8>);

impl Writer {
    /// No value is longer than [`u16::MAX`]: the callers cut texts and names.
    fn field(&mut self, tag: u8, parts: &[&[u8]]) {
        let len: usize = parts.iter().map(|p| p.len()).sum();
        let Ok(n) = u16::try_from(len) else { return };
        self.0.push(tag);
        self.0.extend_from_slice(&n.to_be_bytes());
        for p in parts {
            self.0.extend_from_slice(p);
        }
    }

    fn u32(&mut self, tag: u8, v: Option<u32>) {
        if let Some(v) = v {
            self.field(tag, &[&v.to_be_bytes()]);
        }
    }

    fn u64(&mut self, tag: u8, v: Option<u64>) {
        if let Some(v) = v {
            self.field(tag, &[&v.to_be_bytes()]);
        }
    }

    fn text(&mut self, tag: u8, v: Option<&String>) {
        if let Some(v) = v {
            let mut end = v.len().min(MAX_TEXT);
            while !v.is_char_boundary(end) {
                end -= 1;
            }
            self.field(tag, &[v.get(..end).unwrap_or_default().as_bytes()]);
        }
    }

    fn name(&mut self, tag: u8, v: Option<&EventName>) {
        match v {
            Some(EventName::Plain(n)) => self.field(tag, &[&[0], shortened(n)]),
            Some(EventName::Sealed {
                domain,
                epoch,
                bytes,
            }) => self.field(
                tag,
                &[&[1], &domain.to_bytes(), &epoch.to_be_bytes(), bytes],
            ),
            None => {}
        }
    }
}

fn name_from(bytes: &[u8]) -> Result<EventName> {
    let wrong = || corrupt("a name of the record has a wrong form");
    match bytes.split_first().ok_or_else(wrong)? {
        (0, n) if n.len() <= MAX_NAME => Ok(EventName::Plain(n.to_vec())),
        (1, rest) => {
            let (domain, rest) = rest.split_first_chunk::<16>().ok_or_else(wrong)?;
            let (epoch, rest) = rest.split_first_chunk::<4>().ok_or_else(wrong)?;
            let most = NONCE + GCM_TAG + (2 + MAX_NAME).next_multiple_of(BUCKET);
            if !(NONCE + GCM_TAG + BUCKET..=most).contains(&rest.len()) {
                return Err(wrong());
            }
            Ok(EventName::Sealed {
                domain: DomainId::from_bytes(*domain),
                epoch: KeyEpoch::from_be_bytes(*epoch),
                bytes: rest.to_vec(),
            })
        }
        _ => Err(wrong()),
    }
}

impl AuditEvent {
    /// An event about which nothing more is known yet.
    #[must_use]
    pub const fn new(kind: EventKind, at: Timestamp) -> Self {
        Self {
            kind,
            at,
            export: None,
            uid: None,
            gid: None,
            claimed_uid: None,
            address: None,
            caller: None,
            inode: None,
            folder: None,
            to_folder: None,
            replaced: None,
            name: None,
            to_name: None,
            partial: false,
            mode: None,
            owner: None,
            group: None,
            size: None,
            count: None,
            bytes: None,
            since: None,
            reason: None,
            what: None,
            text: None,
        }
    }

    /// Its bytes.
    #[must_use]
    pub fn encode(&self) -> Vec<u8> {
        let mut w = Writer(Vec::with_capacity(160));
        w.0.push(EVENT_VERSION);
        w.0.extend_from_slice(&(self.kind as u16).to_be_bytes());
        w.0.extend_from_slice(&self.at.secs().to_be_bytes());
        w.0.extend_from_slice(&self.at.subsec_nanos().to_be_bytes());
        w.text(1, self.export.as_ref());
        w.u32(2, self.uid);
        w.u32(3, self.gid);
        w.u32(4, self.claimed_uid);
        if let Some(a) = self.address {
            let v6 = match a {
                IpAddr::V4(a) => a.to_ipv6_mapped(),
                IpAddr::V6(a) => a,
            };
            w.field(5, &[&v6.octets()]);
        }
        w.text(6, self.caller.as_ref());
        w.u64(7, self.inode.map(InodeId::get));
        w.u64(8, self.folder.map(InodeId::get));
        w.u64(9, self.to_folder.map(InodeId::get));
        w.u64(10, self.replaced.map(InodeId::get));
        w.name(11, self.name.as_ref());
        w.name(12, self.to_name.as_ref());
        if self.partial {
            w.field(13, &[]);
        }
        w.u32(14, self.mode);
        w.u32(15, self.owner);
        w.u32(16, self.group);
        w.u64(17, self.size);
        w.u64(18, self.count);
        w.u64(19, self.bytes);
        if let Some(t) = self.since {
            w.field(
                20,
                &[&t.secs().to_be_bytes(), &t.subsec_nanos().to_be_bytes()],
            );
        }
        w.u32(21, self.reason);
        if let Some(k) = self.what {
            w.field(22, &[&(k as u16).to_be_bytes()]);
        }
        w.text(23, self.text.as_ref());
        w.0
    }

    /// Reads an event.
    ///
    /// # Errors
    ///
    /// [`ErrorKind::Corrupt`], or [`ErrorKind::UnsupportedFormat`] for a version or a kind of a newer program.
    pub fn decode(bytes: &[u8]) -> Result<Self> {
        let short = || corrupt("an event of the record is not whole");
        let (head, mut rest) = bytes.split_first_chunk::<HEAD>().ok_or_else(short)?;
        let [version, k0, k1, time @ ..] = head;
        let kind = EventKind::from_u16(u16::from_be_bytes([*k0, *k1]))
            .filter(|_| *version == EVENT_VERSION)
            .ok_or_else(|| {
                Error::new(
                    ErrorKind::UnsupportedFormat,
                    "an event of the record was written by a newer version",
                )
            })?;
        let mut e = Self::new(kind, time_from(time)?);
        let mut last = 0;
        while let Some((&[tag, l0, l1], after)) = rest.split_first_chunk::<3>() {
            let len = usize::from(u16::from_be_bytes([l0, l1]));
            let (v, next) = after.split_at_checked(len).ok_or_else(short)?;
            if tag <= last {
                return Err(corrupt("the fields of an event are not in order"));
            }
            (last, rest) = (tag, next);
            e.set(tag, v)?;
        }
        if rest.is_empty() { Ok(e) } else { Err(short()) }
    }

    fn set(&mut self, tag: u8, v: &[u8]) -> Result<()> {
        match tag {
            1 => self.export = Some(text_from(v)?),
            2 => self.uid = Some(u32_from(v)?),
            3 => self.gid = Some(u32_from(v)?),
            4 => self.claimed_uid = Some(u32_from(v)?),
            5 => {
                let a = Ipv6Addr::from(fixed::<16>(v)?);
                self.address = Some(a.to_ipv4_mapped().map_or(IpAddr::V6(a), IpAddr::V4));
            }
            6 => self.caller = Some(text_from(v)?),
            7 => self.inode = Some(inode_from(v)?),
            8 => self.folder = Some(inode_from(v)?),
            9 => self.to_folder = Some(inode_from(v)?),
            10 => self.replaced = Some(inode_from(v)?),
            11 => self.name = Some(name_from(v)?),
            12 => self.to_name = Some(name_from(v)?),
            13 => {
                fixed::<0>(v)?;
                self.partial = true;
            }
            14 => self.mode = Some(u32_from(v)?),
            15 => self.owner = Some(u32_from(v)?),
            16 => self.group = Some(u32_from(v)?),
            17 => self.size = Some(u64_from(v)?),
            18 => self.count = Some(u64_from(v)?),
            19 => self.bytes = Some(u64_from(v)?),
            20 => self.since = Some(time_from(&fixed::<12>(v)?)?),
            21 => self.reason = Some(u32_from(v)?),
            22 => {
                // A kind of a newer program is no reason to refuse the event.
                self.what = EventKind::from_u16(u16::from_be_bytes(fixed(v)?));
            }
            23 => self.text = Some(text_from(v)?),
            _ => {}
        }
        Ok(())
    }
}

fn fixed<const N: usize>(v: &[u8]) -> Result<[u8; N]> {
    v.try_into()
        .map_err(|_| corrupt("a field of an event has a wrong length"))
}

fn u32_from(v: &[u8]) -> Result<u32> {
    fixed(v).map(u32::from_be_bytes)
}

fn u64_from(v: &[u8]) -> Result<u64> {
    fixed(v).map(u64::from_be_bytes)
}

fn inode_from(v: &[u8]) -> Result<InodeId> {
    InodeId::new(u64_from(v)?).ok_or_else(|| corrupt("an event names the inode 0"))
}

fn time_from(v: &[u8; 12]) -> Result<Timestamp> {
    let [s @ .., a, b, c, d] = v;
    Timestamp::new(i64::from_be_bytes(*s), u32::from_be_bytes([*a, *b, *c, *d]))
        .ok_or_else(|| corrupt("an event has an impossible time"))
}

fn text_from(v: &[u8]) -> Result<String> {
    if v.len() > MAX_TEXT {
        return Err(corrupt("a text of an event is too long"));
    }
    String::from_utf8(v.to_vec()).map_err(|_| corrupt("a text of an event is not UTF-8"))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::crypto::keys::SecretKey;
    use crate::rand::SeededRng;

    fn id(n: u64) -> InodeId {
        InodeId::new(n).unwrap()
    }

    fn full() -> AuditEvent {
        let t = Timestamp::new(1_798_000_000, 5).unwrap();
        AuditEvent {
            kind: EventKind::Renamed,
            at: t,
            export: Some("family".to_owned()),
            uid: Some(1000),
            gid: Some(100),
            claimed_uid: Some(0),
            address: Some("192.168.1.7".parse().unwrap()),
            caller: Some("a phone".to_owned()),
            inode: Some(id(9)),
            folder: Some(id(2)),
            to_folder: Some(id(3)),
            replaced: Some(id(4)),
            name: Some(EventName::Plain(b"a/\xff.txt".to_vec())),
            to_name: Some(EventName::Sealed {
                domain: DomainId::from_bytes([7; 16]),
                epoch: KeyEpoch::from_be_bytes([0, 0, 0, 2]),
                bytes: vec![1; 72],
            }),
            partial: true,
            mode: Some(0o644),
            owner: Some(5),
            group: Some(6),
            size: Some(u64::MAX),
            count: Some(3),
            bytes: Some(1 << 40),
            since: Timestamp::new(-5, 999_999_999),
            reason: Some(13),
            what: Some(EventKind::Written),
            text: Some("snapshot delete".to_owned()),
        }
    }

    #[test]
    fn every_field_comes_back() {
        let e = full();
        assert_eq!(AuditEvent::decode(&e.encode()).unwrap(), e);
        for &kind in EventKind::ALL {
            let e = AuditEvent::new(kind, Timestamp::new(0, 0).unwrap());
            assert_eq!(e.encode().len(), HEAD);
            assert_eq!(AuditEvent::decode(&e.encode()).unwrap(), e);
        }
        let v6 = AuditEvent {
            address: Some("fd00::1".parse().unwrap()),
            ..full()
        };
        assert_eq!(AuditEvent::decode(&v6.encode()).unwrap(), v6);
    }

    #[test]
    fn a_field_of_a_newer_program_is_passed_over_and_a_cut_event_is_not_read() {
        let e = full();
        let mut newer = e.encode();
        let good = newer.clone();
        newer.extend_from_slice(&[200, 0, 2, 1, 1]);
        assert_eq!(AuditEvent::decode(&newer).unwrap(), e);
        let whole: Vec<usize> = (HEAD..good.len())
            .filter(|&n| AuditEvent::decode(&good[..n]).is_ok())
            .collect();
        // Only between two fields: the frame around an event says how long it is.
        assert!(whole.len() <= 23, "{whole:?}");
        let mut twice = good.clone();
        twice.extend_from_slice(&good[good.len() - 18..]);
        assert!(AuditEvent::decode(&twice).is_err());
        newer[0] = 2;
        let e = AuditEvent::decode(&newer).unwrap_err();
        assert_eq!(e.kind(), ErrorKind::UnsupportedFormat);
    }

    #[test]
    fn long_texts_and_paths_are_cut_where_it_hurts_least() {
        let mut path = vec![b'd'; 5000];
        path.extend_from_slice(b"/name");
        let e = AuditEvent {
            text: Some("è".repeat(MAX_TEXT)),
            name: Some(EventName::Plain(path)),
            ..full()
        };
        let back = AuditEvent::decode(&e.encode()).unwrap();
        assert_eq!(back.text.unwrap().len(), MAX_TEXT);
        match back.name.unwrap() {
            EventName::Plain(n) => assert!(n.len() == MAX_NAME && n.ends_with(b"/name")),
            EventName::Sealed { .. } => unreachable!(),
        }
    }

    #[test]
    fn a_sealed_name_opens_only_where_it_belongs() {
        let mut rng = SeededRng::new(1);
        let key = RowKey::new(&SecretKey::random(&mut rng).unwrap()).unwrap();
        let other = RowKey::new(&SecretKey::random(&mut rng).unwrap()).unwrap();
        let (domain, epoch) = (
            DomainId::from_bytes([1; 16]),
            KeyEpoch::from_be_bytes([0, 0, 0, 1]),
        );
        let place = NameContext {
            dataset: DatasetId::from_bytes([2; 16]),
            stream: 1,
            event: 77,
            place: NamePlace::First,
        };
        let mut sizes = Vec::new();
        for name in [&b""[..], b"x", &[b'n'; 30], &[b'n'; 31], &[b'p'; 9000]] {
            let sealed = EventName::seal(name, &key, domain, epoch, &place, &mut rng).unwrap();
            let EventName::Sealed { bytes, .. } = &sealed else {
                unreachable!()
            };
            sizes.push(bytes.len() - NONCE - GCM_TAG);
            assert_eq!(
                sealed
                    .open(&place, |d, e| Ok(
                        (d == domain && e == epoch).then_some(&key)
                    ))
                    .unwrap(),
                Some(shortened(name).to_vec())
            );
            assert_eq!(sealed.open(&place, |_, _| Ok(None)).unwrap(), None);
            assert!(sealed.open(&place, |_, _| Ok(Some(&other))).is_err());
            for wrong in [
                NameContext { event: 78, ..place },
                NameContext { stream: 2, ..place },
                NameContext {
                    place: NamePlace::Second,
                    ..place
                },
                NameContext {
                    dataset: DatasetId::from_bytes([3; 16]),
                    ..place
                },
            ] {
                assert!(sealed.open(&wrong, |_, _| Ok(Some(&key))).is_err());
            }
            // Through the bytes of an event, and with another domain or epoch written beside it.
            let mut e = AuditEvent::new(EventKind::Deleted, Timestamp::new(0, 0).unwrap());
            e.name = Some(sealed.clone());
            assert_eq!(AuditEvent::decode(&e.encode()).unwrap(), e);
            for (d, p) in [
                (DomainId::from_bytes([9; 16]), epoch),
                (domain, KeyEpoch::from_be_bytes([0, 0, 0, 9])),
            ] {
                let moved = EventName::Sealed {
                    domain: d,
                    epoch: p,
                    bytes: bytes.clone(),
                };
                assert!(moved.open(&place, |_, _| Ok(Some(&key))).is_err());
            }
        }
        assert_eq!(sizes, [32, 32, 32, 64, 4128]);
    }

    #[test]
    fn a_name_does_not_get_into_a_log() {
        assert!(!format!("{:?}", full()).contains("txt"));
    }
}
