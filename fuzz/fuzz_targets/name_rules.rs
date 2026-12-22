// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Mohamed-DN and NeroFS contributors
// Additional permission under AGPL-3.0 section 7: NeroFS Plugin Exception 1.0 (LICENSE-EXCEPTION.md)

//! Fuzz target for WP-2.4b name rules, Unicode 16.0 casefold/NFD normalization (`ADR-0015`),
//! SMB representability/PUA mapping (`PC-16`), `ProfileRecord`, and VFS record kinds
//! `0x0120..=0x012F` in both unencrypted and encrypted modes.

#![no_main]

use libfuzzer_sys::fuzz_target;
use nerofs_core::Result;
use nerofs_core::crypto::{DatasetKey, DomainKey, SecretKey};
use nerofs_core::id::{DatasetId, DomainId, Lsn};
use nerofs_core::rand::Rng;
use nerofs_metadata::schema::{
    NameUse, ProfileRecord, fold_name_bytes, fold_name_key, is_smb_representable,
    smb_map_private_use, smb_unmap_private_use, validate_name, validate_utf16_name,
};
use nerofs_vfs::crypto::DatasetCrypto;
use nerofs_vfs::record::{
    FLAG_ENCRYPTED, KIND_WP24B_START, OUTER_HEADER_LEN, PAYLOAD_VERSION, PAYLOAD_VERSION_ENCRYPTED,
    decode, effects, encode,
};

const LSN: Lsn = Lsn::new(7);
const DATASET: DatasetId = DatasetId::from_bytes([0x31; 16]);
const DOMAIN: DomainId = DomainId::from_bytes([0x42; 16]);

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
    let dk = DatasetKey::from_secret(SecretKey::from_bytes([0x53; 32]));
    let domk = DomainKey::from_secret(SecretKey::from_bytes([0x64; 32]));
    DatasetCrypto::new_single_domain(DATASET, DOMAIN, &dk, &domk, Box::new(FuzzRng(9))).ok()
}

fuzz_target!(|data: &[u8]| {
    // 1. ProfileRecord codec round-trip.
    if let Ok(pr) = ProfileRecord::decode(data) {
        assert_eq!(pr.encode().as_slice(), data);
    }

    // 2. Name validation & SMB representability predicate.
    let _ = validate_name(data, NameUse::NewName);
    let _ = validate_name(data, NameUse::Lookup);
    let _ = is_smb_representable(data);

    // 3. Unicode casefold idempotence & no introduced NUL/slash.
    if let Ok(folded) = fold_name_bytes(data) {
        let folded_str = std::str::from_utf8(&folded).expect("fold_name_bytes returns UTF-8");
        assert_eq!(fold_name_key(folded_str), folded);
        if let Ok(orig_str) = std::str::from_utf8(data) {
            if !orig_str.contains('\0') && !orig_str.contains('/') {
                assert!(!folded_str.contains('\0') && !folded_str.contains('/'));
            }
            let mapped = smb_map_private_use(orig_str);
            // Round-trip holds whenever input does not already contain the reserved PUA codepoints.
            let has_reserved_pua = orig_str.chars().any(|c| {
                let u = c as u32;
                (0xF000..=0xF07F).contains(&u)
                    && matches!(
                        char::from_u32(u - 0xF000),
                        Some('\\' | ':' | '*' | '?' | '"' | '<' | '>' | '|')
                    )
            });
            if !has_reserved_pua {
                assert_eq!(smb_unmap_private_use(&mapped), orig_str);
            }
        }
    }

    // 4. UTF-16 validation.
    let units: Vec<u16> = data
        .chunks_exact(2)
        .map(|c| u16::from_be_bytes([c[0], c[1]]))
        .collect();
    if let Ok(utf8) = validate_utf16_name(&units) {
        assert!(std::str::from_utf8(&utf8).is_ok());
        assert!(validate_name(&utf8, NameUse::NewName).is_ok());
    }

    // 5. VFS records in 0x0120..=0x012F.
    let Some((head, tail)) = data.split_at_checked(2) else {
        return;
    };
    let kind = KIND_WP24B_START + u16::from(head[0] & 0x0F);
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
        if let Ok((rk, rbytes)) = encode(&rec, LSN, None) {
            assert_eq!(rk, kind);
            assert_eq!(rbytes, payload);
        }
    }
    if let Some(crypto) = fixed_crypto()
        && let Ok(rec) = decode(kind, &payload, LSN, Some(&crypto))
    {
        let _ = effects(&rec);
        if let Ok((rk, rbytes)) = encode(&rec, LSN, Some(&crypto)) {
            assert_eq!(rk, kind);
            assert_eq!(decode(rk, &rbytes, LSN, Some(&crypto)).ok(), Some(rec));
        }
    }
});
