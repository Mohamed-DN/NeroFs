// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Mohamed-DN and NeroFS contributors
// Additional permission under AGPL-3.0 section 7: NeroFS Plugin Exception 1.0 (LICENSE-EXCEPTION.md)

//! Fuzz target for WP-2.4a codecs: `XattrValue`, `open_domain_xattr`, `parse_orphan_key`, and VFS
//! record decoding focused on `KIND_MKNOD..=KIND_RECLAIM_ORPHAN` (`0x0110..=0x0115`) in both
//! unencrypted and encrypted modes.

#![no_main]

use libfuzzer_sys::fuzz_target;
use nerofs_core::Result;
use nerofs_core::crypto::{DatasetKey, DomainKey, SecretKey};
use nerofs_core::id::{DatasetId, DomainId, InodeId, Lsn};
use nerofs_core::rand::Rng;
use nerofs_metadata::schema::{XattrValue, open_domain_xattr, parse_orphan_key};
use nerofs_vfs::crypto::DatasetCrypto;
use nerofs_vfs::record::{
    FLAG_ENCRYPTED, KIND_WP24A_START, OUTER_HEADER_LEN, PAYLOAD_VERSION, PAYLOAD_VERSION_ENCRYPTED,
    decode, effects, encode,
};

const LSN: Lsn = Lsn::new(7);
const DATASET: DatasetId = DatasetId::from_bytes([0x41; 16]);
const DOMAIN: DomainId = DomainId::from_bytes([0x52; 16]);

#[derive(Debug)]
struct FuzzRng(u64);

impl Rng for FuzzRng {
    fn fill_bytes(&mut self, dest: &mut [u8]) -> Result<()> {
        for chunk in dest.chunks_mut(8) {
            self.0 = self.0.wrapping_add(0x9e37_79b9_7f4a_7c15);
            let mut z = self.0;
            z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
            z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
            z ^= z >> 31;
            let bytes = z.to_le_bytes();
            let n = chunk.len();
            chunk.copy_from_slice(&bytes[..n]);
        }
        Ok(())
    }
}

fn fixed_crypto() -> Option<DatasetCrypto> {
    let dk = DatasetKey::from_secret(SecretKey::from_bytes([0x63; 32]));
    let domk = DomainKey::from_secret(SecretKey::from_bytes([0x74; 32]));
    DatasetCrypto::new_single_domain(DATASET, DOMAIN, &dk, &domk, Box::new(FuzzRng(7))).ok()
}

fuzz_target!(|data: &[u8]| {
    // 1. Metadata xattr value and orphan key codecs.
    if let Ok(xv) = XattrValue::decode(data)
        && let Ok(re) = xv.encode()
    {
        assert_eq!(re, data);
    }
    let _ = parse_orphan_key(data);
    if let Some(ino) = InodeId::new(2) {
        let key = SecretKey::from_bytes([0x85; 32]);
        let _ = open_domain_xattr(
            &key,
            DATASET,
            DOMAIN,
            ino,
            data.first().copied().unwrap_or(1),
            data,
        );
    }

    // 2. VFS records focused on 0x0110..=0x0115 (plus surrounding WP-2.4a reserved kinds).
    let Some((head, tail)) = data.split_at_checked(2) else {
        return;
    };
    let kind = KIND_WP24A_START + u16::from(head[0] & 0x0F);
    let encrypted_hint = head[1] & 0x40 != 0;
    let payload: Vec<u8> = if head[1] & 0x80 != 0 {
        let mut p = Vec::with_capacity(OUTER_HEADER_LEN + tail.len());
        p.extend_from_slice(&if encrypted_hint {
            [PAYLOAD_VERSION_ENCRYPTED, FLAG_ENCRYPTED]
        } else {
            [PAYLOAD_VERSION, 0]
        });
        p.extend_from_slice(&DOMAIN.to_bytes());
        p.extend_from_slice(&0u32.to_be_bytes());
        p.extend_from_slice(tail);
        p
    } else {
        tail.to_vec()
    };

    if let Ok(rec) = decode(kind, &payload, LSN, None) {
        let _ = effects(&rec);
        let re = encode(&rec, LSN, None);
        assert!(re.is_ok());
        if let Ok((rk, rbytes)) = re {
            assert_eq!(rk, kind);
            assert_eq!(rbytes, payload);
        }
    }
    if let Some(crypto) = fixed_crypto()
        && let Ok(rec) = decode(kind, &payload, LSN, Some(&crypto))
    {
        let _ = effects(&rec);
        let re = encode(&rec, LSN, Some(&crypto));
        assert!(re.is_ok());
        if let Ok((rk, rbytes)) = re {
            assert_eq!(rk, kind);
            assert_eq!(decode(rk, &rbytes, LSN, Some(&crypto)).ok(), Some(rec));
        }
    }
});
