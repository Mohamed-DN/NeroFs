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
use nerofs_journal::dir::{JournalDir, JournalFile};
use nerofs_metadata::acl::{Ace, AceFlags, AceMask, AceType, AceWho, Acl};
use nerofs_metadata::engine::{Commit, MetadataEngine, WriteTxn};
use nerofs_storage::object::cdc::ChunkPolicy;
use nerofs_storage::object::tier::{LocalTier, PackBackend, SimObject};

use super::DATASET;
use super::object::{ObjStack, make_crypto};
use crate::crypto::DatasetCrypto;
use crate::data::{ApplyMode, DataStore};
use crate::data_object::ObjectData;
use crate::record::EngineEffect;
use crate::vfs::SetAttr;
use crate::vfs::overlay::{effect_kvs, get_inode};

const ROOT: InodeId = InodeId::ROOT;
const SECRET: DomainId = DomainId::from_bytes([0x77; 16]);

fn root() -> Principal {
    Principal::root()
}

/// Gives the empty directory `dir` the domain `domain` by changing its row in a closed dataset.
fn set_domain_offline(
    s: &ObjStack,
    crypto: &DatasetCrypto,
    dir: InodeId,
    (domain, epoch): (DomainId, KeyEpoch),
) {
    let mut inode = get_inode(&s.engine.read().unwrap(), dir, Some(crypto))
        .unwrap()
        .unwrap();
    inode.domain_id = domain;
    inode.key_epoch = epoch;
    let row = EngineEffect::PutInode(dir, inode.encode());
    let mut w = s.engine.write().unwrap();
    for (key, value) in effect_kvs(&row, Some(crypto), false).unwrap() {
        w.put(&key, &value.unwrap()).unwrap();
    }
    w.commit(Commit::Checkpoint).unwrap();
}

/// Every envelope in `raw`.
pub(super) fn envelopes(mut raw: &[u8]) -> Vec<Vec<u8>> {
    let mut found = Vec::new();
    while let Some(at) = raw.windows(4).position(|w| w == b"NFCE") {
        let len = raw.get(at + HEADER_LEN - 4..at + HEADER_LEN).unwrap();
        let end = at + HEADER_LEN + u32::from_be_bytes(len.try_into().unwrap()) as usize;
        found.push(raw.get(at..end).unwrap().to_vec());
        // Not into the content: the four letters also come up in it by chance.
        raw = &raw[end..];
    }
    found
}

#[test]
fn an_envelope_ends_where_its_header_says() {
    let mut one = vec![0; HEADER_LEN];
    one[..4].copy_from_slice(b"NFCE");
    one[HEADER_LEN - 4..].copy_from_slice(&8_u32.to_be_bytes());
    one.extend(b"xNFCExyz");
    let raw = [b"index", &one[..], b"..", &one[..], b"end"].concat();
    assert_eq!(envelopes(&raw), [one.clone(), one]);
}

/// The erase domain and key epoch in the header of every envelope in `raw`.
pub(super) fn envelope_keys(raw: &[u8]) -> BTreeSet<(DomainId, KeyEpoch)> {
    let headers = envelopes(raw)
        .into_iter()
        .map(|e| parse_header(&e).unwrap());
    headers.map(|h| (h.domain_id, h.key_epoch)).collect()
}

pub(super) fn pack_keys(s: &ObjStack) -> BTreeSet<(DomainId, KeyEpoch)> {
    let packs = s.pack_backend.list_packs().unwrap();
    packs
        .into_iter()
        .flat_map(|p| envelope_keys(&s.pack_backend.read_pack(p).unwrap()))
        .collect()
}

pub(super) fn journal_keys(s: &ObjStack) -> BTreeSet<(DomainId, KeyEpoch)> {
    let segments = s.dir.list().unwrap();
    segments
        .iter()
        .flat_map(|name| envelope_keys(&s.dir.open(name).unwrap().read_all().unwrap()))
        .collect()
}

/// F5: a file belongs to the domain of its inode in the journal, the manifest and the packs, both
/// when it is applied normally and when a crash leaves it to replay.
#[test]
fn a_file_is_sealed_under_the_domain_of_its_directory() {
    for crash in [None, Some(false), Some(true)] {
        for epoch in [KeyEpoch::INITIAL, KeyEpoch::new(2)] {
            file_is_sealed_under_its_domain(crash, epoch);
        }
    }
}

fn file_is_sealed_under_its_domain(crash: Option<bool>, epoch: KeyEpoch) {
    let secret = (SECRET, epoch);
    let crypto = make_crypto(0x25D_0001);
    let mut rng = SeededRng::new(0x25D_0002);
    let key = DomainKey::random(&mut rng).unwrap();
    crypto.register_domain(SECRET, epoch, &key).unwrap();
    let mut s = ObjStack::new(16 << 20, ChunkPolicy::TestSmallFastCdc);
    let open = |s: &ObjStack| {
        s.open_with_data(Some(Arc::clone(&crypto)), u64::MAX)
            .unwrap()
    };

    let (v, _) = open(&s);
    let dir = v.mkdir(&root(), ROOT, b"secret", 0o700).unwrap().ino;
    v.close().unwrap();
    set_domain_offline(&s, &crypto, dir, secret);

    let (mut v, mut data) = open(&s);
    let body: Vec<u8> = (0..40_000u32).flat_map(u32::to_le_bytes).collect();
    let durable = Durability::LocalDurable;
    let f = v.create(&root(), dir, b"f", 0o600).unwrap().ino;
    v.write(&root(), f, 0, &body, durable).unwrap();
    // A file that inherits an ACL is created by another record.
    let heir = Ace {
        ace_type: AceType::Allow,
        flags: AceFlags::FILE_INHERIT,
        mask: AceMask::READ_DATA,
        who: AceWho::Uid(3100),
    };
    v.setacl(&root(), dir, &Acl::new(vec![heir.clone()]).unwrap())
        .unwrap();
    let h = v.create(&root(), dir, b"h", 0o600).unwrap().ino;
    v.write(&root(), h, 0, b"inherits", durable).unwrap();
    let inherited = v.getacl(&root(), h).unwrap().0;
    assert!(inherited.aces().iter().any(|a| a.who == heir.who));
    assert_eq!(journal_keys(&s), BTreeSet::from([secret]), "{crash:?}");
    if let Some(power) = crash {
        drop((v, data));
        s.crash(power, &mut rng);
        (v, data) = open(&s);
    }
    v.checkpoint().unwrap();
    assert_eq!(pack_keys(&s), BTreeSet::from([secret]), "{crash:?}");

    // Every edit that cuts a chunk carves again, now over an existing manifest.
    v.write(&root(), f, 100, b"changed", durable).unwrap();
    v.checkpoint().unwrap();
    v.punch_hole(&root(), f, 50_001, 1_001).unwrap();
    v.checkpoint().unwrap();
    let shorter = SetAttr {
        size: Some(100_003),
        ..SetAttr::default()
    };
    v.setattr(&root(), f, shorter).unwrap();
    v.checkpoint().unwrap();
    assert_eq!(pack_keys(&s), BTreeSet::from([secret]), "{crash:?}");
    for id in [f, h] {
        let manifest = data.committed_manifest(id).unwrap().unwrap();
        assert_eq!(manifest.domain_id, SECRET);
    }

    // A file outside the directory stays under the key of the dataset.
    let g = v.create(&root(), ROOT, b"g", 0o600).unwrap().ino;
    v.write(&root(), g, 0, b"public", durable).unwrap();
    v.checkpoint().unwrap();
    let default = (crypto.default_domain(), KeyEpoch::INITIAL);
    assert_eq!(pack_keys(&s), BTreeSet::from([secret, default]));

    // Without the key of the directory its files are gone, and only they.
    assert_eq!(v.read(&root(), f, 100, 7).unwrap(), b"changed");
    crypto.erase_domain_keys(&[SECRET]).unwrap();
    for id in [f, h] {
        let gone = v.read(&root(), id, 0, 7).unwrap_err();
        assert_eq!(gone.kind(), ErrorKind::Stale);
    }
    assert_eq!(v.read(&root(), g, 0, 6).unwrap(), b"public");
}

/// A replayed write that finds no manifest names no domain, so its bytes are not sealed under a
/// guessed key.
#[test]
fn a_lost_manifest_is_reported_and_no_key_is_guessed() {
    let store = |crypto| {
        let tier = LocalTier::open(SimObject::new(), DATASET, 16 << 20, 64 << 10).unwrap();
        ObjectData::new(
            tier,
            DATASET,
            crypto,
            ChunkPolicy::TestSmallFastCdc,
            1 << 30,
        )
    };
    let id = InodeId::new(77).unwrap();
    let data = store(Some(make_crypto(1)));
    data.write_at(id, 0, b"bytes", ApplyMode::Recovery).unwrap();
    let lost = data.sync_dirty().unwrap_err();
    assert_eq!(lost.kind(), ErrorKind::Corrupt);
    assert!(lost.to_string().contains("77"), "{lost}");

    // A later record that removes the file settles it, as in every legitimate replay.
    let data = store(Some(make_crypto(1)));
    data.write_at(id, 0, b"bytes", ApplyMode::Recovery).unwrap();
    data.remove(id, ApplyMode::Recovery).unwrap();
    data.sync_dirty().unwrap();
}

/// An edit that cuts a chunk carves the part it keeps again. That part gets the newest key of the
/// file's own domain, although the older key, under which the chunk was stored, still works.
#[test]
fn what_an_edit_keeps_of_a_chunk_gets_the_newest_key_of_its_domain() {
    type Edit = fn(&ObjectData<SimObject>, InodeId);
    let edits: [(&str, Edit); 3] = [
        ("truncate", |data, id| {
            data.truncate(id, 100_003, ApplyMode::Steady).unwrap();
        }),
        ("punch", |data, id| {
            data.punch_hole(id, 50_001, 1_001, ApplyMode::Steady)
                .unwrap();
        }),
        ("write", |data, id| {
            data.write_at(id, 50_001, b"changed", ApplyMode::Steady)
                .unwrap();
        }),
    ];
    for (what, edit) in edits {
        let crypto = make_crypto(0x25D_0003);
        let mut rng = SeededRng::new(0x25D_0004);
        let (old, new) = (KeyEpoch::new(1), KeyEpoch::new(2));
        let mut add_key = |epoch| {
            let key = DomainKey::random(&mut rng).unwrap();
            crypto.register_domain(SECRET, epoch, &key).unwrap();
        };
        // The number that every domain starts with is taken too, so no wrong choice fails by itself.
        add_key(KeyEpoch::INITIAL);
        add_key(old);
        let tier = LocalTier::open(SimObject::new(), DATASET, 16 << 20, 64 << 10).unwrap();
        let policy = ChunkPolicy::TestSmallFastCdc;
        let data = ObjectData::new(tier, DATASET, Some(Arc::clone(&crypto)), policy, 1 << 30);
        let id = InodeId::new(77).unwrap();
        let mut body: Vec<u8> = (0..40_000u32).flat_map(u32::to_le_bytes).collect();
        data.create_empty(id, SECRET).unwrap();
        data.write_at(id, 0, &body, ApplyMode::Steady).unwrap();
        data.sync_dirty().unwrap();
        let chunks = || -> Vec<_> {
            let manifest = data.committed_manifest(id).unwrap().unwrap();
            let refs = manifest.extents.iter().filter_map(|e| e.chunk_ref());
            refs.map(|c| (c.address, c.key_epoch)).collect()
        };
        let before = chunks();
        assert!(before.iter().all(|(_, epoch)| *epoch == old));

        add_key(new);
        edit(&data, id);
        data.sync_dirty().unwrap();
        let after = chunks();
        assert!(after.iter().any(|c| !before.contains(c)), "{what}");
        for chunk in after {
            // A chunk that no edit touched stays as it is, under its old key.
            let expected = if before.contains(&chunk) { old } else { new };
            assert_eq!(chunk.1, expected, "{what}");
        }
        match what {
            "truncate" => body.truncate(100_003),
            "punch" => body[50_001..51_002].fill(0),
            _ => body[50_001..50_008].copy_from_slice(b"changed"),
        }
        assert_eq!(data.read_at(id, 0, body.len()).unwrap(), body, "{what}");
    }
}
