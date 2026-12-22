// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Mohamed-DN and NeroFS contributors
// Additional permission under AGPL-3.0 section 7: NeroFS Plugin Exception 1.0 (LICENSE-EXCEPTION.md)

//! Fuzz target for the VFS journal record decoder and the MB-3 schema decoders (WP-1.5 batch B1
//! gate G5, WP-MB3 §6).
//!
//! Any (kind, payload) must decode or be rejected without a panic; a decoded record re-encodes to
//! exactly the bytes it was decoded from, and its effects can be computed. The same holds for the
//! value decoders of the schema: inode records (with symlink targets and the create-verifier
//! tail), cookie-index entries, directory entries and the format record.
//!
//! Input layout: the first byte selects the mode. `0xF0..=0xF3` fuzz one schema decoder with the
//! rest of the input. Otherwise the first two bytes pick the kind, with two hints so the
//! generated inputs reach the VFS range: bit 7 of the first byte maps the kind into
//! `0x0100..=0x010F` and bit 6 prefixes the v3 payload version byte (`3`).

#![no_main]

use libfuzzer_sys::fuzz_target;
use nerofs_core::id::Lsn;
use nerofs_metadata::schema::{CookieEntry, Dirent, FormatRecord, InodeRecord};
use nerofs_vfs::record::{decode, effects, encode};

const LSN: Lsn = Lsn::new(7);

fn schema(selector: u8, bytes: &[u8]) {
    match selector {
        0 => {
            if let Ok(r) = InodeRecord::decode(bytes) {
                assert_eq!(r.encode(), bytes);
            }
        }
        1 => {
            if let Ok(r) = CookieEntry::decode(bytes) {
                assert_eq!(r.encode(), bytes);
            }
        }
        2 => {
            if let Ok(r) = Dirent::decode(bytes) {
                assert_eq!(r.encode().as_slice(), bytes);
            }
        }
        _ => {
            if let Ok(r) = FormatRecord::decode(bytes) {
                assert_eq!(r.encode().as_slice(), bytes);
            }
        }
    }
}

fuzz_target!(|data: &[u8]| {
    if let Some((&first, rest)) = data.split_first()
        && (0xF0..=0xF3).contains(&first)
    {
        schema(first & 0x0F, rest);
        return;
    }
    // The first two bytes pick the kind; the rest is the payload.
    let Some((head, tail)) = data.split_at_checked(2) else {
        return;
    };
    let mut kind = u16::from_be_bytes([head[0], head[1]]);
    if head[0] & 0x80 != 0 {
        kind = 0x0100 | u16::from(head[1] & 0x0F);
    }
    let payload: Vec<u8> = if head[0] & 0x40 != 0 {
        std::iter::once(3u8).chain(tail.iter().copied()).collect()
    } else {
        tail.to_vec()
    };
    if let Ok(record) = decode(kind, &payload, LSN, None) {
        let _ = effects(&record);
        let encoded = encode(&record, LSN, None);
        assert!(encoded.is_ok());
        if let Ok((k, again)) = encoded {
            assert_eq!(k, kind);
            assert_eq!(again, payload);
        }
    }
});
