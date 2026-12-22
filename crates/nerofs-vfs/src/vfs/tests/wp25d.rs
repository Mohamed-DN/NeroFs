// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Mohamed-DN and NeroFS contributors
// Additional permission under AGPL-3.0 section 7: NeroFS Plugin Exception 1.0 (LICENSE-EXCEPTION.md)

//! WP-2.5d tests: erase domains in the VFS (ADR-0014).

use std::collections::BTreeSet;
use std::sync::Arc;

use nerofs_core::ErrorKind;
use nerofs_core::crypto::{DomainKey, HEADER_LEN, parse_header};
use nerofs_core::durability::Durability;
use nerofs_core::id::{DomainId, InodeId, KeyEpoch};
use nerofs_core::principal::Principal;
use nerofs_core::rand::SeededRng;
use nerofs_metadata::engine::{Commit, MetadataEngine, WriteTxn};
use nerofs_storage::object::cdc::ChunkPolicy;
use nerofs_storage::object::tier::PackBackend;

use super::object::{ObjStack, make_crypto};
use crate::crypto::DatasetCrypto;
use crate::record::EngineEffect;
use crate::vfs::overlay::{effect_kvs, get_inode};

const ROOT: InodeId = InodeId::ROOT;
const SECRET: DomainId = DomainId::from_bytes([0x77; 16]);

fn root() -> Principal {
    Principal::root()
}

/// Gives the empty directory `dir` the domain `domain` by changing its row in a closed dataset.
fn set_domain_offline(s: &ObjStack, crypto: &DatasetCrypto, dir: InodeId, domain: DomainId) {
    let mut inode = get_inode(&s.engine.read().unwrap(), dir, Some(crypto))
        .unwrap()
        .unwrap();
    inode.domain_id = domain;
    let row = EngineEffect::PutInode(dir, inode.encode());
    let mut w = s.engine.write().unwrap();
    for (key, value) in effect_kvs(&row, Some(crypto), false).unwrap() {
        w.put(&key, &value.unwrap()).unwrap();
    }
    w.commit(Commit::Checkpoint).unwrap();
}

/// The erase domain in the header of every envelope found in the packs.
fn pack_domains(s: &ObjStack) -> BTreeSet<DomainId> {
    let mut out = BTreeSet::new();
    for pack in s.pack_backend.list_packs().unwrap() {
        let raw = s.pack_backend.read_pack(pack).unwrap();
        for (at, magic) in raw.windows(4).enumerate() {
            if magic == b"NFCE" {
                let len = raw.get(at + HEADER_LEN - 4..at + HEADER_LEN).unwrap();
                let len = u32::from_be_bytes(len.try_into().unwrap()) as usize;
                let envelope = raw.get(at..at + HEADER_LEN + len).unwrap();
                out.insert(parse_header(envelope).unwrap().domain_id);
            }
        }
    }
    out
}

/// F5: a file belongs to the domain of its inode in the journal, the manifest and the packs, both
/// when it is applied normally and when a crash leaves it to replay.
#[test]
fn a_file_is_sealed_under_the_domain_of_its_directory() {
    for crash in [None, Some(false), Some(true)] {
        let crypto = make_crypto(0x25D_0001);
        let mut rng = SeededRng::new(0x25D_0002);
        let key = DomainKey::random(&mut rng).unwrap();
        crypto
            .register_domain(SECRET, KeyEpoch::INITIAL, &key)
            .unwrap();
        let mut s = ObjStack::new(16 << 20, ChunkPolicy::TestSmallFastCdc);

        let (v, _) = s
            .open_with_data(Some(Arc::clone(&crypto)), u64::MAX)
            .unwrap();
        let dir = v.mkdir(&root(), ROOT, b"secret", 0o700).unwrap().ino;
        v.close().unwrap();
        set_domain_offline(&s, &crypto, dir, SECRET);

        let (mut v, mut data) = s
            .open_with_data(Some(Arc::clone(&crypto)), u64::MAX)
            .unwrap();
        let body: Vec<u8> = (0..40_000u32).flat_map(u32::to_le_bytes).collect();
        let f = v.create(&root(), dir, b"f", 0o600).unwrap().ino;
        v.write(&root(), f, 0, &body, Durability::LocalDurable)
            .unwrap();
        if let Some(power) = crash {
            drop((v, data));
            s.crash(power, &mut rng);
            (v, data) = s
                .open_with_data(Some(Arc::clone(&crypto)), u64::MAX)
                .unwrap();
        }
        v.checkpoint().unwrap();
        assert_eq!(pack_domains(&s), BTreeSet::from([SECRET]), "{crash:?}");
        // A partial overwrite carves again, now over an existing manifest.
        v.write(&root(), f, 100, b"changed", Durability::LocalDurable)
            .unwrap();
        v.checkpoint().unwrap();
        assert_eq!(pack_domains(&s), BTreeSet::from([SECRET]), "{crash:?}");
        assert_eq!(
            data.committed_manifest(f).unwrap().unwrap().domain_id,
            SECRET
        );

        // A file outside the directory stays under the key of the dataset.
        let g = v.create(&root(), ROOT, b"g", 0o600).unwrap().ino;
        v.write(&root(), g, 0, b"public", Durability::LocalDurable)
            .unwrap();
        v.checkpoint().unwrap();
        let default = crypto.default_domain();
        assert_eq!(pack_domains(&s), BTreeSet::from([SECRET, default]));

        // Without the key of the directory its file is gone, and only its file.
        assert_eq!(v.read(&root(), f, 100, 7).unwrap(), b"changed");
        crypto.erase_domain_keys(&[SECRET]).unwrap();
        assert_eq!(
            v.read(&root(), f, 100, 7).unwrap_err().kind(),
            ErrorKind::PermissionDenied
        );
        assert_eq!(v.read(&root(), g, 0, 6).unwrap(), b"public");
    }
}
