// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Mohamed-DN and NeroFS contributors
// Additional permission under AGPL-3.0 section 7: NeroFS Plugin Exception 1.0 (LICENSE-EXCEPTION.md)

//! Fuzz target for schema v2 value decoders, AEAD envelopes (`NFMV`, `NFDV`), and reserved key
//! parsers (WP-2.1b gate G5).
//!
//! Any input must decode or be rejected cleanly without panicking, and every decoded value struct
//! must re-encode to the exact input bytes.

#![no_main]

use libfuzzer_sys::fuzz_target;
use nerofs_core::crypto::{
    DatasetKey, DomainKey, SecretKey, derive_dataset_subkeys, derive_domain_subkeys,
};
use nerofs_core::id::{DatasetId, DomainId, InodeId, KeyEpoch};
use nerofs_metadata::schema::{
    CookieEntry, Dirent, DomainRecord, EncryptedCookieEntry, EncryptedDirent, FileType,
    FormatRecord, InodeRecord, NameBinding, open_domain_name, open_domain_symlink, open_meta_value,
    parse_acl_key, parse_casefold_key, parse_cookie_key, parse_dedup_key, parse_dirent_key,
    parse_domain_key, parse_encrypted_dirent_key, parse_inode_key, parse_manifest_key,
    parse_protocol_key, parse_quota_key, parse_snapshot_key, parse_xattr_key, validate_nfdv_header,
};

const DATASET: DatasetId = DatasetId::from_bytes([0x11; 16]);
const DOMAIN: DomainId = DomainId::from_bytes([0x22; 16]);

fuzz_target!(|data: &[u8]| {
    let Some((&sel, rest)) = data.split_first() else {
        return;
    };
    match sel % 24 {
        0 => {
            if let Ok(r) = FormatRecord::decode(rest) {
                assert_eq!(r.encode().as_slice(), rest);
            }
        }
        1 => {
            if let Ok(r) = InodeRecord::decode(rest) {
                assert_eq!(r.encode().as_slice(), rest);
            }
        }
        2 => {
            if let Ok(r) = Dirent::decode(rest) {
                assert_eq!(r.encode().as_slice(), rest);
            }
        }
        3 => {
            if let Ok(r) = CookieEntry::decode(rest) {
                assert_eq!(r.encode().as_slice(), rest);
            }
        }
        4 => {
            if let Ok(r) = DomainRecord::decode(rest) {
                assert_eq!(r.encode().as_slice(), rest);
            }
        }
        5 => {
            if let Ok(r) = EncryptedDirent::decode(rest) {
                assert_eq!(r.encode().as_slice(), rest);
            }
        }
        6 => {
            if let Ok(r) = EncryptedCookieEntry::decode(rest) {
                assert_eq!(r.encode().as_slice(), rest);
            }
        }
        7 => {
            let dk = DatasetKey::from_secret(SecretKey::from_bytes([0x33; 32]));
            if let Ok(sub) = derive_dataset_subkeys(&dk, DATASET) {
                let _ = open_meta_value(&sub, DATASET, b"fuzz-key", rest);
            }
        }
        8 => {
            let domk = DomainKey::from_secret(SecretKey::from_bytes([0x44; 32]));
            if let Ok(sub) = derive_domain_subkeys(&domk, DOMAIN, KeyEpoch::INITIAL) {
                let parent = InodeId::ROOT;
                for binding in [
                    NameBinding::Entry {
                        parent,
                        child: parent,
                        file_type: FileType::Regular,
                        cookie: 3,
                    },
                    NameBinding::Casefold { row_key: rest },
                    NameBinding::Record { parent },
                ] {
                    let _ = open_domain_name(&sub.name, DATASET, DOMAIN, binding, rest);
                }
            }
        }
        9 => {
            let domk = DomainKey::from_secret(SecretKey::from_bytes([0x44; 32]));
            if let Ok(sub) = derive_domain_subkeys(&domk, DOMAIN, KeyEpoch::INITIAL) {
                let _ = open_domain_symlink(&sub.data, DATASET, DOMAIN, InodeId::ROOT, rest);
            }
        }
        10 => {
            let _ = validate_nfdv_header(rest, 32);
            let _ = validate_nfdv_header(rest, 0);
        }
        11 => {
            let _ = parse_inode_key(rest);
        }
        12 => {
            let _ = parse_dirent_key(rest);
        }
        13 => {
            let _ = parse_encrypted_dirent_key(rest);
        }
        14 => {
            let _ = parse_cookie_key(rest);
        }
        15 => {
            let _ = parse_domain_key(rest);
        }
        16 => {
            let _ = parse_casefold_key(rest);
        }
        17 => {
            let _ = parse_xattr_key(rest);
        }
        18 => {
            let _ = parse_acl_key(rest);
        }
        19 => {
            let _ = parse_manifest_key(rest);
        }
        20 => {
            let _ = parse_snapshot_key(rest);
        }
        21 => {
            let _ = parse_quota_key(rest);
        }
        22 => {
            let _ = parse_protocol_key(rest);
        }
        _ => {
            let _ = parse_dedup_key(rest);
        }
    }
});
