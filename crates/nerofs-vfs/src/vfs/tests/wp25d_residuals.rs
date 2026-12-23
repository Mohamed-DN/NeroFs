// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Mohamed-DN and NeroFS contributors
// Additional permission under AGPL-3.0 section 7: NeroFS Plugin Exception 1.0 (LICENSE-EXCEPTION.md)

//! What an erase does *not* remove, and what follows from deduplication inside a domain (ADR-0014 D9).
//! These tests keep that table honest: they fail when a remnant is no longer there, too.

use std::time::Duration;

use nerofs_core::crypto::{HEADER_LEN, parse_header};
use nerofs_core::durability::Durability;
use nerofs_core::id::{InodeId, KeyEpoch};
use nerofs_journal::dir::{JournalDir, JournalFile};
use nerofs_metadata::acl::Acl;
use nerofs_metadata::engine::{MetadataEngine, ReadTxn};
use nerofs_metadata::erase::EraseState;
use nerofs_metadata::quota::QuotaSubject;
use nerofs_metadata::schema::{
    EncryptedDirent, InodeRecord, NameBinding, acl_key, inode_key, open_domain_name,
    parse_encrypted_dirent_key,
};
use nerofs_storage::object::pack::verify_pack_bytes;
use nerofs_storage::object::tier::PackBackend;

use super::DATASET;
use super::object::ObjStack;
use super::sim_keys::DEFAULT;
use super::wp25d::envelopes;
use super::wp25d_domains::{Setup, admin, mkdir, put_file, root};
use super::wp25d_erase::seal;
use crate::vfs::SetAttr;
use crate::vfs::overlay::open_value;

const ROOT: InodeId = InodeId::ROOT;

/// Rows 1, 3 and 4: whoever kept a copy of the metadata still reads the attributes and the ACL of an
/// erased file, sees which directory had how many entries, and reads the name of the erased directory
/// itself. The names inside it are gone.
#[test]
fn erase_residual_attrs_documented() {
    let mut s = Setup::new(0x25D_D001);
    s.window = Duration::ZERO;
    let v = s.open();
    let dir = mkdir(&v, ROOT, b"case 4711");
    let domain = v.set_directory_domain(&admin(), dir).unwrap();
    let f = put_file(&v, dir, b"name", &[7; 12_345]);
    let owner = SetAttr {
        uid: Some(3100),
        ..SetAttr::default()
    };
    v.setattr(&root(), f, owner).unwrap();
    v.setacl(&root(), f, &Acl::from_mode(0o640, false)).unwrap();
    v.checkpoint().unwrap();
    let range = (std::ops::Bound::Unbounded, std::ops::Bound::Unbounded);
    let copy = s.s.engine.read().unwrap();
    let copy = copy.range(range.0, range.1, usize::MAX).unwrap();
    seal(&v, domain);
    let progress = v.advance_erases().unwrap();
    assert_eq!(progress.moved[0].state, EraseState::Destroyed);

    // The keys as they are now, after the erase.
    let crypto = s.keys.crypto();
    let row = |key: &[u8]| {
        let (_, raw) = copy.iter().find(|(k, _)| k == key).unwrap();
        open_value(Some(&crypto), key, raw.clone()).unwrap()
    };
    let inode = InodeRecord::decode(&row(&inode_key(f))).unwrap();
    assert_eq!(
        (inode.size, inode.uid, inode.domain_id),
        (12_345, 3100, domain)
    );
    assert!(!Acl::decode(&row(&acl_key(f))).unwrap().aces().is_empty());
    let default = crypto.domain_subkeys(DEFAULT, KeyEpoch::INITIAL).unwrap();
    assert!(crypto.domain_subkeys(domain, KeyEpoch::INITIAL).is_err());
    let mut entries = Vec::new();
    for (key, raw) in copy.iter().filter(|(key, _)| key[0] == b'D') {
        let (parent, _) = parse_encrypted_dirent_key(key).unwrap();
        let entry = EncryptedDirent::decode(raw).unwrap();
        let binding = NameBinding::Entry {
            parent,
            child: entry.child,
            file_type: entry.file_type,
            cookie: entry.cookie,
        };
        let open = |d| open_domain_name(&default, DATASET, d, binding, &entry.enc_name);
        let name = open(DEFAULT).or_else(|_| open(domain)).ok();
        entries.push((parent, entry.child, name.map(|(_, name)| name)));
    }
    entries.sort();
    let root_entry = (ROOT, dir, Some(b"case 4711".to_vec()));
    assert_eq!(entries, [root_entry, (dir, f, None)]);
    v.close().unwrap();
}

/// Row 2: the header of a chunk names its domain, its key epoch and its length, and nothing that comes
/// from the content. Without any key the packs of an erased domain still pass their checks.
#[test]
fn erase_header_fields_only_and_erase_scrub_without_key() {
    let mut s = Setup::new(0x25D_D002);
    s.window = Duration::ZERO;
    let v = s.open();
    let mut domains = Vec::new();
    for name in [&b"a"[..], b"b"] {
        let dir = mkdir(&v, ROOT, name);
        domains.push(v.set_directory_domain(&admin(), dir).unwrap());
        put_file(&v, dir, b"f", &[9; 700]);
    }
    v.checkpoint().unwrap();
    seal(&v, domains[0]);
    v.advance_erases().unwrap();
    v.checkpoint().unwrap();
    let mut found = Vec::new();
    for pack in s.s.pack_backend.list_packs().unwrap() {
        let raw = s.s.pack_backend.read_pack(pack).unwrap();
        verify_pack_bytes(&raw, Some(DATASET)).unwrap();
        found.extend(envelopes(&raw));
    }
    let [mut a, b] = [0, 1].map(|i| {
        let mut own = found.iter();
        own.find(|e| parse_header(e).unwrap().domain_id == domains[i])
            .unwrap()
            .clone()
    });
    let mut header = parse_header(&a).unwrap();
    let other = parse_header(&b).unwrap();
    assert_ne!(header.salt, other.salt);
    assert_ne!(a[HEADER_LEN..], b[HEADER_LEN..]);
    // The same content in both, and the salt and the domain are the only fields that differ.
    (header.domain_id, header.salt) = (other.domain_id, other.salt);
    assert_eq!(header, other);
    a.truncate(HEADER_LEN);
    assert_ne!(a, b[..HEADER_LEN]);
    v.close().unwrap();
}

/// How many bytes the journal has.
fn journal_len(s: &ObjStack) -> usize {
    let segments = super::segment_files(&s.dir);
    let len = |name: &String| s.dir.open(name).unwrap().read_all().unwrap().len();
    segments.iter().map(len).sum()
}

/// Row 12: a write does the same work whether its content is new or already there, and the usage of its
/// owner does not tell either.
#[test]
fn dedup_no_write_timing_oracle_and_dedup_quota_logical() {
    let s = Setup::new(0x25D_D003);
    let v = s.open();
    v.set_quota_accounting(true).unwrap();
    let files = [b"known1", b"known2", b"other1"].map(|name| {
        let r = root();
        v.create(&r, ROOT, name, 0o600).unwrap().ino
    });
    let used = || v.quota(QuotaSubject::Dataset).unwrap().usage;
    let write = |ino, byte: u8| {
        let packs = s.s.pack_backend.list_packs().unwrap();
        let before = (journal_len(&s.s), used().bytes);
        v.write(&root(), ino, 0, &[byte; 20_000], Durability::LocalDurable)
            .unwrap();
        assert_eq!(s.s.pack_backend.list_packs().unwrap(), packs);
        (journal_len(&s.s) - before.0, used().bytes - before.1)
    };
    let first = write(files[0], 1);
    v.checkpoint().unwrap();
    let known = write(files[1], 1);
    let new = write(files[2], 2);
    assert_eq!((known, first), (new, new));
    assert_eq!(known.1, 20_000);
    v.checkpoint().unwrap();
    assert_eq!(used().bytes, 60_000);
    v.close().unwrap();
}
