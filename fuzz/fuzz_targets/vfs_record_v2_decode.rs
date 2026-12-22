// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Mohamed-DN and NeroFS contributors
// Additional permission under AGPL-3.0 section 7: NeroFS Plugin Exception 1.0 (LICENSE-EXCEPTION.md)

//! Fuzz target for VFS record decoding in both unencrypted and encrypted (`DatasetCrypto`)
//! modes (WP-2.1b gate G5).
//!
//! Any (kind, payload) must decode or be rejected cleanly without panicking; when decoding
//! succeeds, computing `effects` must succeed and re-encoding in unencrypted mode must round-trip.

#![no_main]

use libfuzzer_sys::fuzz_target;
use nerofs_core::Result;
use nerofs_core::crypto::{DatasetKey, DomainKey, SecretKey};
use nerofs_core::id::{DatasetId, DomainId, Lsn};
use nerofs_core::rand::Rng;
use nerofs_metadata::schema::seal_meta_value;
use nerofs_vfs::crypto::DatasetCrypto;
use nerofs_vfs::record::{
    FLAG_ENCRYPTED, OUTER_HEADER_LEN, PAYLOAD_VERSION, PAYLOAD_VERSION_ENCRYPTED, decode, effects,
    encode,
};

const LSN: Lsn = Lsn::new(7);
const DATASET: DatasetId = DatasetId::from_bytes([0x51; 16]);
const DOMAIN: DomainId = DomainId::from_bytes([0x62; 16]);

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
    let dk = DatasetKey::from_secret(SecretKey::from_bytes([0x73; 32]));
    let domk = DomainKey::from_secret(SecretKey::from_bytes([0x84; 32]));
    DatasetCrypto::new_single_domain(DATASET, DOMAIN, &dk, &domk, Box::new(FuzzRng(1))).ok()
}

/// `body` as the sealed body of a record of `kind` in the zero domain: random payloads never get
/// past the seal, and the erase records exist only in encrypted datasets.
fn sealed_payload(crypto: &DatasetCrypto, kind: u16, body: &[u8]) -> Option<Vec<u8>> {
    let mut aad_key = kind.to_be_bytes().to_vec();
    aad_key.extend_from_slice(&[0; 20]);
    aad_key.extend_from_slice(&LSN.get().to_be_bytes());
    let mut payload = vec![PAYLOAD_VERSION_ENCRYPTED, FLAG_ENCRYPTED];
    payload.extend_from_slice(&[0; OUTER_HEADER_LEN - 2]);
    let sealed = crypto
        .with_rng(|rng| seal_meta_value(crypto.dataset_subkeys(), DATASET, &aad_key, body, rng));
    payload.extend_from_slice(&sealed.ok()?);
    Some(payload)
}

fuzz_target!(|data: &[u8]| {
    let Some((head, tail)) = data.split_at_checked(2) else {
        return;
    };
    let mut kind = u16::from_be_bytes([head[0], head[1]]);
    if head[0] & 0x80 != 0 {
        // Focus generated inputs across valid and reserved VFS kind ranges (0x0100..=0x017F).
        kind = 0x0100 | u16::from(head[1] & 0x7F);
    }
    if head[0] & 0x10 != 0
        && let Some(crypto) = fixed_crypto()
        && let Some(payload) = sealed_payload(&crypto, kind, tail)
        && let Ok(rec) = decode(kind, &payload, LSN, Some(&crypto))
    {
        let _ = effects(&rec);
        let re = encode(&rec, LSN, Some(&crypto));
        assert!(re.is_ok_and(|(k, p)| {
            k == kind && decode(k, &p, LSN, Some(&crypto)).ok() == Some(rec)
        }));
    }
    let encrypted_hint = head[0] & 0x40 != 0;
    let payload: Vec<u8> = if head[0] & 0x20 != 0 {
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
