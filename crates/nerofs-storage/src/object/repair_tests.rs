// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Mohamed-DN and NeroFS contributors
// Additional permission under AGPL-3.0 section 7: NeroFS Plugin Exception 1.0 (LICENSE-EXCEPTION.md)

//! Scrub, salvage, repair and drain-around-damage tests (WP-2.5b §3 to §6, storage half).

use std::cell::Cell;
use std::collections::{BTreeMap, BTreeSet};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Barrier};

use nerofs_core::id::ChunkAddress;
use nerofs_core::rand::SeededRng;
use nerofs_core::{ErrorKind, Result};

use super::damage::RawDamage;
use super::pack::PACK_HEADER_LEN;
use super::remote::{
    ObjectMeta, PutOpts, PutReceipt, RemoteCaps, RemoteFault, RemoteHealth, RemoteStore, SimRemote,
};
use super::remote_object::{encode_remote_object, remote_object_key};
use super::remote_tier::{DrainedPack, RemoteCatalog};
use super::repair::{NoRepairSource, ReservedBytes};
use super::salvage::salvage_scan;
use super::scrub::{ScrubBudget, ScrubItem, ScrubVerdict};
use super::testkit::{
    CAPACITY, DS, all_live, bridge, bridge_to, drain, drain_all, envelope, nothing_reserved,
    open_tier, scrub_local, scrub_remote, seal_pack,
};
use super::tier::{ChunkSpan, LocalTier, PackBackend, SimObject, SimReadFault};

type Item = (ChunkAddress, Vec<u8>);

fn items(seed: u64, count: usize) -> Vec<Item> {
    let mut rng = SeededRng::new(seed);
    (0..count)
        .map(|i| envelope(&mut rng, i % 2 == 0, 1, 700 + i * 37))
        .collect()
}

fn addresses(items: &[Item]) -> BTreeSet<ChunkAddress> {
    items.iter().map(|i| i.0).collect()
}

fn envelopes(items: &[Item]) -> Vec<Vec<u8>> {
    items.iter().map(|i| i.1.clone()).collect()
}

fn span_of(tier: &LocalTier<SimObject>, pack: u64, address: ChunkAddress) -> ChunkSpan {
    let sealed = tier.sealed_pack(pack).unwrap().unwrap();
    *sealed.spans.iter().find(|s| s.0 == address).unwrap()
}

/// Flips one bit inside the envelope of `address` in local pack `pack`.
fn damage_local(packs: &SimObject, tier: &LocalTier<SimObject>, pack: u64, address: ChunkAddress) {
    let (_, offset, _) = span_of(tier, pack, address);
    let flip = RawDamage::BitFlip {
        offset: offset as usize + 90,
        mask: 0x10,
    };
    assert!(packs.inject(pack, &flip).unwrap());
}

#[test]
fn salvage_scan_finds_every_undamaged_live_chunk() {
    let all = items(1, 5);
    let packs = SimObject::new();
    let tier = open_tier(&packs);
    let id = seal_pack(&tier, &envelopes(&all));
    let spans = tier.sealed_pack(id).unwrap().unwrap().spans;
    let good = packs.read_pack(id).unwrap();
    // The first and the last chunk in the file are dead; damage each part of the second.
    let live: BTreeSet<_> = spans[1..4].iter().map(|s| s.0).collect();
    let second = spans[1].1 as usize;
    for hit in [second, second + 5, second + 80, second + 83, second + 200] {
        let mut bytes = good.clone();
        bytes[3] ^= 0xFF; // unusable pack header
        bytes[hit] ^= 0x01;
        for known in [None, Some(spans.as_slice())] {
            let scan = salvage_scan(&bytes, known, &live);
            assert!(scan.complete);
            let want: BTreeSet<_> = spans[2..4].iter().map(|s| s.0).collect();
            let got: BTreeSet<_> = scan.chunks.keys().copied().collect();
            assert_eq!(got, want, "hit={hit} catalog={}", known.is_some());
        }
    }
    // Wrong offsets are not believed, and the walk still finds the chunks.
    let wrong: Vec<_> = spans.iter().map(|s| (s.0, u64::MAX, s.2)).collect();
    assert_eq!(salvage_scan(&good, Some(&wrong), &live).chunks.len(), 3);
    assert!(
        salvage_scan(&good, None, &BTreeSet::new())
            .chunks
            .is_empty()
    );
    assert!(salvage_scan(&[], None, &live).chunks.is_empty());
}

#[test]
fn salvage_scan_of_a_stub_is_complete() {
    // Found by the T-K1 harness: the spans past the end used up the hashing budget.
    let all = items(17, 4);
    let tier = open_tier(&SimObject::new());
    let id = seal_pack(&tier, &envelopes(&all));
    let spans = tier.sealed_pack(id).unwrap().unwrap().spans;
    let bytes = tier.read_raw_pack(id).unwrap();
    let scan = salvage_scan(&bytes[..200], Some(&spans), &addresses(&all));
    assert!(scan.complete && scan.chunks.is_empty());
}

#[test]
fn quarantined_pack_is_salvaged_without_a_catalog() {
    let all = items(2, 4);
    let live = addresses(&all);
    let packs = SimObject::new();
    let tier = open_tier(&packs);
    let id = seal_pack(&tier, &envelopes(&all));
    drop(tier);
    packs.corrupt_pack_byte(id, 10, 0x01).unwrap();

    let tier = open_tier(&packs);
    assert_eq!(tier.quarantined_packs().unwrap().len(), 1);
    let found = scrub_local(&tier, 1);
    assert_eq!(found.len(), 1);
    assert_eq!(
        (found[0].pack_id, found[0].item, found[0].verdict),
        (id, ScrubItem::Pack, ScrubVerdict::Damaged)
    );
    let done = tier
        .salvage_pack(
            id,
            None,
            &live,
            &NoRepairSource,
            &all_live,
            &nothing_reserved,
        )
        .unwrap();
    assert!(done.source_removable());
    assert_eq!(done.repaired.unwrap().chunks.len(), all.len());
    tier.remove_packs(&[id]).unwrap();
    assert!(scrub_local(&tier, 1).is_empty());
    for (address, env) in &all {
        assert_eq!(&tier.get_chunk(*address).unwrap(), env);
    }
}

#[test]
fn quarantined_pack_reads_around_bad_sectors() {
    let all = items(3, 3);
    let live = addresses(&all);
    let packs = SimObject::new();
    let tier = open_tier(&packs);
    let id = seal_pack(&tier, &envelopes(&all));
    drop(tier);
    packs.corrupt_pack_byte(id, 10, 0x01).unwrap();
    let tier = open_tier(&packs);
    // The read of the whole file fails; the reads of single blocks work.
    packs.queue_read_fault(SimReadFault::Io).unwrap();
    let done = tier
        .salvage_pack(
            id,
            None,
            &live,
            &NoRepairSource,
            &all_live,
            &nothing_reserved,
        )
        .unwrap();
    assert!(done.source_removable());
    assert_eq!(done.repaired.unwrap().chunks.len(), all.len());
}

#[test]
fn local_chunk_is_repaired_from_the_remote_and_not_twice() {
    let all = items(4, 4);
    let live = addresses(&all);
    let packs = SimObject::new();
    let remote = SimRemote::new();
    let tier = open_tier(&packs);
    let id = seal_pack(&tier, &envelopes(&all));
    let br = bridge(&remote);
    drain_all(&br, &tier);
    damage_local(&packs, &tier, id, all[1].0);

    let found = scrub_local(&tier, 1500);
    assert_eq!(found.len(), 1);
    assert_eq!(found[0].item, ScrubItem::Chunk(all[1].0));
    let done = br
        .repair_local_pack(&tier, DS, id, &live, &all_live, &nothing_reserved)
        .unwrap();
    assert!(done.source_removable());
    let new = done.repaired.unwrap();
    assert_ne!(new.pack_id, id);
    // The preferred copy is the new one, and a second repair has nothing left to do.
    assert_eq!(tier.get_chunk(all[1].0).unwrap(), all[1].1);
    let again = br
        .repair_local_pack(&tier, DS, id, &live, &all_live, &nothing_reserved)
        .unwrap();
    assert!(again.repaired.is_none() && again.source_removable());
    tier.remove_packs(&[id]).unwrap();
    assert!(scrub_local(&tier, 1).is_empty());
    assert_eq!(br.check_local_catalog(&tier).unwrap(), vec![]);
}

#[test]
fn damage_without_another_copy_keeps_the_pack() {
    let all = items(5, 3);
    let live = addresses(&all);
    let packs = SimObject::new();
    let tier = open_tier(&packs);
    let id = seal_pack(&tier, &envelopes(&all));
    damage_local(&packs, &tier, id, all[0].0);
    let done = tier
        .evacuate_pack(id, &live, &NoRepairSource, &all_live, &nothing_reserved)
        .unwrap();
    assert_eq!(done.unrecoverable, vec![all[0].0]);
    assert!(!done.source_removable());
    assert_eq!(done.repaired.unwrap().chunks.len(), 2);
    // An offline remote is not evidence that the chunk is lost.
    let remote = SimRemote::new();
    let br = bridge(&remote);
    let other = open_tier(&SimObject::new());
    seal_pack(&other, &envelopes(&all));
    drain_all(&br, &other);
    remote.set_offline(true).unwrap();
    let done = br
        .repair_local_pack(&tier, DS, id, &live, &all_live, &nothing_reserved)
        .unwrap();
    assert!(done.unrecoverable.is_empty());
    assert_eq!(done.unavailable, vec![all[0].0]);
    assert!(!done.source_removable());
}

#[test]
fn repair_does_not_resurrect_a_chunk_that_died() {
    let all = items(6, 2);
    let packs = SimObject::new();
    let tier = open_tier(&packs);
    let id = seal_pack(&tier, &envelopes(&all));
    let both: BTreeMap<_, _> = all.iter().cloned().collect();
    let keep = all[0].0;

    // Alive before the write, dead at publication.
    let calls = Cell::new(0);
    let dies_late = |asked: &BTreeSet<ChunkAddress>| -> Result<BTreeSet<ChunkAddress>> {
        calls.set(calls.get() + 1);
        Ok(asked
            .iter()
            .copied()
            .filter(|&a| calls.get() == 1 || a == keep)
            .collect())
    };
    let new = tier
        .stage_repair(both.clone(), &dies_late, &nothing_reserved)
        .unwrap()
        .unwrap();
    assert_eq!(new.chunks, vec![keep]);
    assert_eq!(packs.list_packs().unwrap(), vec![id, new.pack_id]);

    let nothing_lives =
        |_: &BTreeSet<ChunkAddress>| -> Result<BTreeSet<ChunkAddress>> { Ok(BTreeSet::new()) };
    assert!(
        tier.stage_repair(both, &nothing_lives, &nothing_reserved)
            .unwrap()
            .is_none()
    );
    assert_eq!(packs.list_packs().unwrap(), vec![id, new.pack_id]);
}

#[test]
fn repair_refuses_bad_candidates_readbacks_and_unstable_reads() {
    let all = items(7, 2);
    let live = addresses(&all);
    let packs = SimObject::new();
    let tier = open_tier(&packs);
    let id = seal_pack(&tier, &envelopes(&all));

    let wrong = BTreeMap::from([(all[0].0, all[1].1.clone())]);
    let err = tier
        .stage_repair(wrong, &all_live, &nothing_reserved)
        .unwrap_err();
    assert_eq!(err.kind(), ErrorKind::Corrupt);

    // The new pack does not read back: it is removed and the old copies stay in use.
    let flip = SimReadFault::FlipByte {
        offset: 200,
        xor: 4,
    };
    packs.queue_read_fault(flip).unwrap();
    let err = tier
        .stage_repair(all.iter().cloned().collect(), &all_live, &nothing_reserved)
        .unwrap_err();
    assert_eq!(err.kind(), ErrorKind::Corrupt);
    assert_eq!(packs.list_packs().unwrap(), vec![id]);

    // Two reads differ: scrub says so, and repair writes nothing.
    let flip = SimReadFault::FlipByte { offset: 9, xor: 4 };
    packs.queue_read_fault(flip).unwrap();
    let found = scrub_local(&tier, 1 << 20);
    assert_eq!(found.len(), 1);
    assert_eq!(found[0].verdict, ScrubVerdict::Unstable);
    packs.queue_read_fault(flip).unwrap();
    let done = tier
        .evacuate_pack(id, &live, &NoRepairSource, &all_live, &nothing_reserved)
        .unwrap();
    assert_eq!(done.unstable.len(), 1);
    assert!(done.repaired.is_none() && !done.source_removable());
    assert_eq!(packs.list_packs().unwrap(), vec![id]);
}

#[test]
fn scrub_reads_the_medium_and_resumes_anywhere() {
    let all = items(8, 6);
    let packs = SimObject::new();
    let tier = open_tier(&packs);
    let first = seal_pack(&tier, &envelopes(&all[..3]));
    let second = seal_pack(&tier, &envelopes(&all[3..]));
    let (_, offset, _) = span_of(&tier, second, all[4].0);
    let flip = RawDamage::BitFlip {
        offset: offset as usize + 1,
        mask: 1,
    };
    assert!(packs.inject_medium(second, &flip).unwrap());
    // The page cache still has the good bytes, so a normal read sees nothing.
    assert_eq!(tier.get_chunk(all[4].0).unwrap(), all[4].1);
    let want = scrub_local(&tier, u64::MAX);
    assert_eq!(want.len(), 1);
    assert_eq!(want[0].item, ScrubItem::Chunk(all[4].0));
    for max_bytes in [0, 1, 900, 2000] {
        assert_eq!(scrub_local(&tier, max_bytes), want, "max_bytes={max_bytes}");
    }

    // Framing damage in a running process, and a pack that disappeared.
    assert!(
        packs
            .inject(first, &RawDamage::Truncate { len: 0 })
            .unwrap()
    );
    packs.delete_pack_raw(second).unwrap();
    let found = scrub_local(&tier, u64::MAX);
    assert_eq!(found.iter().filter(|f| f.pack_id == first).count(), 4);
    let gone: Vec<_> = found.iter().filter(|f| f.pack_id == second).collect();
    assert_eq!(gone.len(), 1);
    assert_eq!(gone[0].cause, ErrorKind::NotFound);
}

#[test]
fn drain_gets_past_damage_only_if_nothing_live_is_lost() {
    let all = items(9, 6);
    let packs = SimObject::new();
    let remote = SimRemote::new();
    let tier = open_tier(&packs);
    let br = bridge(&remote);
    let bad = seal_pack(&tier, &envelopes(&all[..3]));
    let good = seal_pack(&tier, &envelopes(&all[3..]));
    damage_local(&packs, &tier, bad, all[0].0);

    // The damaged chunk is live and has no other copy.
    let live = addresses(&all);
    let before = (packs.list_packs().unwrap(), tier.used_bytes().unwrap());
    for _ in 0..2 {
        let out = drain(&br, &tier, &live);
        assert_eq!(out.blocked, BTreeSet::from([all[0].0]));
        assert!(out.packs.iter().any(|p| p.pack_id == good));
        assert!(out.packs.iter().all(|p| p.pack_id != bad));
        assert!(out.interrupted.is_none());
    }

    // The damaged chunk is dead: its pack no longer blocks the rest, and is never uploaded.
    let live = addresses(&all[1..]);
    let out = drain(&br, &tier, &live);
    assert!(out.blocked.is_empty());
    assert!(out.packs.iter().all(|p| p.pack_id != bad));
    br.commit_catalog(out.packs).unwrap();
    for address in &live {
        assert!(br.catalog().contains_chunk(*address).unwrap());
    }
    assert!(!br.catalog().contains_chunk(all[0].0).unwrap());
    assert!(scrub_remote(&br, true).is_empty());
    let again = drain(&br, &tier, &live);
    assert!(again.packs.is_empty());
    let after = (packs.list_packs().unwrap(), tier.used_bytes().unwrap());
    assert_eq!(after, before, "a drain adds nothing locally");
}

#[test]
fn drain_never_acknowledges_a_quarantined_pack() {
    let all = items(10, 2);
    let live = addresses(&all);
    let packs = SimObject::new();
    let remote = SimRemote::new();
    let tier = open_tier(&packs);
    let id = seal_pack(&tier, &envelopes(&all));
    drop(tier);
    packs.corrupt_pack_byte(id, 0, 0x01).unwrap();
    let tier = open_tier(&packs);
    let br = bridge(&remote);
    let out = drain(&br, &tier, &live);
    assert_eq!(out.blocked, live);
    assert!(out.packs.is_empty());
    assert!(remote.all_object_versions().unwrap().is_empty());
    let done = br
        .repair_local_pack(&tier, DS, id, &live, &all_live, &nothing_reserved)
        .unwrap();
    assert!(done.source_removable());
    let out = drain(&br, &tier, &live);
    assert_eq!(out.packs.len(), 1);
}

#[test]
fn drain_takes_another_id_when_the_object_is_foreign() {
    let all = items(11, 4);
    let remote = SimRemote::new();
    let br = bridge(&remote);
    let old = open_tier(&SimObject::new());
    seal_pack(&old, &envelopes(&all[..2]));
    let live = addresses(&all[..2]);
    drain(&br, &old, &live);
    let foreign = remote.get_object(&remote_object_key(DS, 1)).unwrap();

    let tier = open_tier(&SimObject::new());
    seal_pack(&tier, &envelopes(&all[2..]));
    let live = addresses(&all[2..]);
    let out = drain(&br, &tier, &live);
    assert_eq!(out.packs.len(), 1);
    assert!(out.packs[0].pack_id > 1);
    assert_eq!(tier.pack_ids().unwrap(), vec![1]);
    assert_eq!(
        remote.get_object(&remote_object_key(DS, 1)).unwrap(),
        foreign,
        "the other object is left alone"
    );
}

#[test]
fn drain_copies_a_chunk_shared_by_two_damaged_packs_once() {
    let all = items(15, 3);
    let packs = SimObject::new();
    let tier = open_tier(&packs);
    let first = seal_pack(&tier, &envelopes(&all[..2]));
    let shared: BTreeMap<_, _> = all[1..].iter().cloned().collect();
    let second = tier
        .stage_repair(shared, &all_live, &nothing_reserved)
        .unwrap()
        .unwrap()
        .pack_id;
    damage_local(&packs, &tier, first, all[0].0);
    damage_local(&packs, &tier, second, all[2].0);

    let br = bridge(&SimRemote::new());
    let out = drain(&br, &tier, &addresses(&all));
    assert_eq!(out.blocked, BTreeSet::from([all[0].0, all[2].0]));
    assert_eq!(out.packs.len(), 1);
    assert_eq!(out.packs[0].chunks.len(), 1);
    assert_eq!(out.packs[0].chunks[0].0, all[1].0);
}

#[test]
fn drain_that_is_interrupted_returns_what_it_verified() {
    let all = items(16, 3);
    let live = addresses(&all);
    let tier = open_tier(&SimObject::new());
    for item in &all {
        seal_pack(&tier, std::slice::from_ref(&item.1));
    }
    let remote = SimRemote::new();
    // Only the check of the second upload fails; a HEAD ignores faults meant for other calls.
    remote.queue_head_fault(RemoteFault::LostAck).unwrap();
    remote.queue_head_fault(RemoteFault::Timeout).unwrap();
    let br = bridge(&remote);
    let out = drain(&br, &tier, &live);
    assert_eq!(out.interrupted.unwrap().kind(), ErrorKind::Unavailable);
    assert_eq!(out.packs.len(), 1);
    assert_eq!(out.blocked, addresses(&all[1..]));
    assert!(br.catalog().pack_ids().unwrap().is_empty(), "not committed");
}

#[test]
fn foreign_ids_are_skipped_and_never_use_up_the_id_space() {
    let all = items(19, 2);
    let live = addresses(&all);
    let packs = SimObject::new();
    let tier = open_tier(&packs);
    let id = seal_pack(&tier, &envelopes(&all));
    damage_local(&packs, &tier, id, all[0].0);
    let remote = SimRemote::new();
    let put = PutOpts {
        if_not_exists: true,
    };
    for taken in (id..id + 200).chain([u64::MAX - 1, u64::MAX]) {
        remote
            .put_object(&remote_object_key(DS, taken), b"foreign", put)
            .unwrap();
    }
    let br = bridge(&remote);
    let out = drain(&br, &tier, &live);
    assert!(out.interrupted.is_none());
    assert_eq!(out.packs.len(), 1);
    assert_eq!(out.packs[0].pack_id, id + 200);
    let next = seal_pack(&tier, &envelopes(&items(20, 1)));
    assert_eq!(next, id + 201);
}

/// A store whose listing is behind, so that the ids in use cannot be seen.
#[derive(Debug)]
struct Unlisted(SimRemote);

impl RemoteStore for Unlisted {
    fn caps(&self) -> RemoteCaps {
        self.0.caps()
    }
    fn put_object(&self, key: &str, body: &[u8], opts: PutOpts) -> Result<PutReceipt> {
        self.0.put_object(key, body, opts)
    }
    fn get_range(&self, key: &str, start: u64, len: usize) -> Result<Vec<u8>> {
        self.0.get_range(key, start, len)
    }
    fn get_object(&self, key: &str) -> Result<Vec<u8>> {
        self.0.get_object(key)
    }
    fn head_object(&self, key: &str) -> Result<ObjectMeta> {
        self.0.head_object(key)
    }
    fn delete_object(&self, key: &str) -> Result<()> {
        self.0.delete_object(key)
    }
    fn list_objects(&self, _: &str, _: Option<&str>, _: usize) -> Result<Vec<ObjectMeta>> {
        Ok(Vec::new())
    }
    fn health(&self) -> RemoteHealth {
        self.0.health()
    }
}

#[test]
fn too_many_unseen_foreign_ids_are_an_outage_that_passes() {
    let all = items(23, 1);
    let tier = open_tier(&SimObject::new());
    let id = seal_pack(&tier, &envelopes(&all));
    let remote = SimRemote::new();
    let put = PutOpts {
        if_not_exists: true,
    };
    for taken in id..id + 100 {
        remote
            .put_object(&remote_object_key(DS, taken), b"foreign", put)
            .unwrap();
    }
    let br = bridge_to(Arc::new(Unlisted(remote)));
    let out = drain(&br, &tier, &addresses(&all));
    assert_eq!(out.interrupted.unwrap().kind(), ErrorKind::Unavailable);
    let out = drain(&br, &tier, &addresses(&all));
    assert!(out.interrupted.is_none() && out.blocked.is_empty());
}

#[test]
fn repair_leaves_the_space_of_acknowledged_writes_alone() {
    let all = items(21, 3);
    let live = addresses(&all);
    let packs = SimObject::new();
    let tier = open_tier(&packs);
    let id = seal_pack(&tier, &envelopes(&all));
    damage_local(&packs, &tier, id, all[0].0);
    let used = tier.used_bytes().unwrap();
    drop(tier);
    let mut lost = live.clone();
    lost.remove(&all[0].0);

    // Room for one more pack of this size, but not beside what was acknowledged.
    let tier = LocalTier::open_degraded(packs.clone(), DS, 2 * used, 8 << 20).unwrap();
    let evacuate = |reserved: &ReservedBytes<'_>| {
        tier.evacuate_pack(id, &lost, &NoRepairSource, &all_live, reserved)
    };
    let seen = Cell::new(0);
    let err = evacuate(&|| {
        seen.set(tier.used_bytes()?);
        Ok(used)
    })
    .unwrap_err();
    assert_eq!(err.kind(), ErrorKind::NoSpace);
    assert!(
        seen.get() > used,
        "admission must see the pack being written"
    );
    assert_eq!(tier.used_bytes().unwrap(), used, "given back");
    assert_eq!(packs.list_packs().unwrap(), vec![id]);
    let done = evacuate(&nothing_reserved).unwrap();
    assert!(done.source_removable() && done.repaired.is_some());
    assert_eq!(tier.used_bytes().unwrap(), seen.get());
    tier.remove_packs(&[id]).unwrap();
    tier.stage_chunk(all[0].1.clone()).unwrap();
}

/// Holds up one read until the test has removed the pack under it.
#[derive(Debug, Clone)]
struct SlowRead {
    inner: SimObject,
    gate: Arc<Barrier>,
    armed: Arc<AtomicBool>,
}

impl PackBackend for SlowRead {
    fn list_packs(&self) -> Result<Vec<u64>> {
        self.inner.list_packs()
    }
    fn read_pack(&self, pack_id: u64) -> Result<Vec<u8>> {
        self.inner.read_pack(pack_id)
    }
    fn read_pack_range(&self, pack_id: u64, offset: u64, len: usize) -> Result<Vec<u8>> {
        if self.armed.swap(false, Ordering::SeqCst) {
            self.gate.wait();
            self.gate.wait();
        }
        self.inner.read_pack_range(pack_id, offset, len)
    }
    fn write_pack(&self, pack_id: u64, bytes: &[u8]) -> Result<()> {
        self.inner.write_pack(pack_id, bytes)
    }
    fn remove_pack(&self, pack_id: u64) -> Result<()> {
        self.inner.remove_pack(pack_id)
    }
    fn sync_pack(&self, pack_id: u64) -> Result<()> {
        self.inner.sync_pack(pack_id)
    }
    fn sync_dir(&self) -> Result<()> {
        self.inner.sync_dir()
    }
}

#[test]
fn read_that_races_with_pack_removal_finds_the_chunk() {
    let item = items(22, 1).remove(0);
    for copied in [true, false] {
        let backend = SlowRead {
            inner: SimObject::new(),
            gate: Arc::new(Barrier::new(2)),
            armed: Arc::default(),
        };
        let tier = LocalTier::open(backend.clone(), DS, CAPACITY, 8 << 20).unwrap();
        tier.stage_chunk(item.1.clone()).unwrap();
        tier.sync().unwrap();
        backend.armed.store(true, Ordering::SeqCst);
        std::thread::scope(|s| {
            let reader = s.spawn(|| tier.get_chunk_if_present(item.0));
            backend.gate.wait();
            if copied {
                tier.stage_repair(BTreeMap::from([item.clone()]), &all_live, &nothing_reserved)
                    .unwrap();
            }
            tier.remove_packs(&[1]).unwrap();
            backend.gate.wait();
            // Without another copy it is absent, so that the remote can serve it; never `Corrupt`.
            let want = copied.then(|| item.1.clone());
            assert_eq!(reader.join().unwrap().unwrap(), want);
        });
    }
}

#[test]
fn both_tiers_damaged_in_different_chunks_are_merged() {
    let all = items(12, 4);
    let live = addresses(&all);
    let packs = SimObject::new();
    let remote = SimRemote::new();
    let tier = open_tier(&packs);
    let id = seal_pack(&tier, &envelopes(&all));
    let br = bridge(&remote);
    drain_all(&br, &tier);
    damage_local(&packs, &tier, id, all[0].0);
    let (_, offset, _) = span_of(&tier, id, all[1].0);
    let key = remote_object_key(DS, id);
    remote
        .corrupt_current_byte(&key, offset as usize + 50, 0x08)
        .unwrap();

    // Shallow cannot see damage in a body; deep names the chunk.
    assert!(scrub_remote(&br, false).is_empty());
    let found = scrub_remote(&br, true);
    assert!(
        found
            .iter()
            .any(|f| f.item == ScrubItem::Chunk(all[1].0) && f.verdict == ScrubVerdict::Damaged)
    );

    let fixed = br
        .repair_remote_pack(&tier, DS, id, &live, &all_live)
        .unwrap();
    assert_eq!(fixed.removed, vec![id]);
    assert!(fixed.unrecoverable.is_empty());
    // Nothing is deleted before the caller has committed the replacement.
    assert!(remote.head_object(&key).is_ok());
    br.catalog()
        .apply_gc(fixed.added.into_iter().collect(), &fixed.removed)
        .unwrap();
    br.delete_packs(DS, &fixed.removed).unwrap();
    let done = br
        .repair_local_pack(&tier, DS, id, &live, &all_live, &nothing_reserved)
        .unwrap();
    assert!(done.source_removable());
    tier.remove_packs(&[id]).unwrap();
    assert!(scrub_remote(&br, true).is_empty());
    assert!(scrub_remote(&br, false).is_empty());
    assert!(scrub_local(&tier, 1).is_empty());
    // A healthy object is left as it is.
    let new_id = br.catalog().pack_ids().unwrap()[0];
    let none = br
        .repair_remote_pack(&tier, DS, new_id, &live, &all_live)
        .unwrap();
    assert!(none.added.is_none() && none.removed.is_empty());
}

#[test]
fn damage_that_was_uploaded_with_a_matching_pack_hash_is_repaired() {
    let all = items(18, 3);
    let live = addresses(&all);
    let packs = SimObject::new();
    let remote = SimRemote::new();
    let tier = open_tier(&packs);
    let id = seal_pack(&tier, &envelopes(&all));
    // What an upload without per-chunk verification would have left behind.
    let spans = tier.sealed_pack(id).unwrap().unwrap().spans;
    let mut bytes = tier.read_raw_pack(id).unwrap();
    bytes[spans[1].1 as usize + 50] ^= 0x10;
    let (object, pack_hash) = encode_remote_object(DS, id, &bytes).unwrap();
    let key = remote_object_key(DS, id);
    let put = PutOpts {
        if_not_exists: true,
    };
    remote.put_object(&key, &object, put).unwrap();
    let br = bridge(&remote);
    br.commit_catalog(vec![DrainedPack {
        pack_id: id,
        pack_len: bytes.len() as u64,
        pack_hash,
        etag: remote.head_object(&key).unwrap().etag,
        chunks: spans.clone(),
    }])
    .unwrap();

    assert!(scrub_remote(&br, false).is_empty());
    let found = scrub_remote(&br, true);
    assert_eq!(found.len(), 1);
    assert_eq!(found[0].item, ScrubItem::Chunk(spans[1].0));
    let fixed = br
        .repair_remote_pack(&tier, DS, id, &live, &all_live)
        .unwrap();
    assert_eq!(fixed.removed, vec![id]);
    assert_eq!(fixed.added.unwrap().chunks.len(), 3);
}

#[test]
fn unrecoverable_remote_chunk_keeps_the_object() {
    let all = items(13, 3);
    let live = addresses(&all);
    let remote = SimRemote::new();
    let br = bridge(&remote);
    let source = open_tier(&SimObject::new());
    let id = seal_pack(&source, &envelopes(&all));
    drain_all(&br, &source);
    let (_, offset, _) = span_of(&source, id, all[2].0);
    let key = remote_object_key(DS, id);
    remote
        .corrupt_current_byte(&key, offset as usize, 1)
        .unwrap();
    let empty = open_tier(&SimObject::new());
    empty.reserve_pack_ids_through(id).unwrap();
    let res = br
        .repair_remote_pack(&empty, DS, id, &live, &all_live)
        .unwrap();
    assert_eq!(res.unrecoverable, vec![all[2].0]);
    assert!(res.added.is_none() && res.removed.is_empty());
    assert_eq!(remote.all_object_versions().unwrap().len(), 1);
}

#[test]
fn remote_outage_pauses_scrub_without_findings() {
    let all = items(14, 2);
    let remote = SimRemote::new();
    let br = bridge(&remote);
    let tier = open_tier(&SimObject::new());
    let id = seal_pack(&tier, &envelopes(&all));
    drain_all(&br, &tier);
    let start = br.begin_remote_scrub().unwrap();
    remote.set_offline(true).unwrap();
    for deep in [false, true] {
        let step = if deep {
            br.scrub_deep_step(DS, start, ScrubBudget::default())
        } else {
            br.scrub_shallow_step(DS, start, ScrubBudget::default())
        }
        .unwrap();
        assert!(step.paused && step.findings.is_empty());
        assert_eq!(step.cursor, Some(start));
    }
    remote.set_offline(false).unwrap();
    assert!(scrub_remote(&br, false).is_empty());
    // A missing object and a truncated one are both visible to a shallow pass.
    let key = remote_object_key(DS, id);
    remote.truncate_current(&key, PACK_HEADER_LEN).unwrap();
    assert_eq!(scrub_remote(&br, false).len(), 1);
    remote.delete_raw(&key).unwrap();
    for deep in [false, true] {
        let found = scrub_remote(&br, deep);
        assert_eq!(found.len(), 1);
        assert_eq!(found[0].verdict, ScrubVerdict::Damaged);
    }
}

#[test]
fn catalog_record_is_rebuilt_from_a_verified_object_only() {
    let all = items(31, 4);
    let packs = SimObject::new();
    let remote = SimRemote::new();
    let tier = open_tier(&packs);
    let id = seal_pack(&tier, &envelopes(&all));
    let br = bridge(&remote);
    drain_all(&br, &tier);
    let committed = br.catalog().get_pack(id).unwrap().unwrap();
    let mut rebuilt = br.rebuild_catalog_record(DS, id).unwrap();
    rebuilt.chunks.sort_unstable();
    let mut want = committed.clone();
    want.chunks.sort_unstable();
    assert_eq!(rebuilt, want);

    let key = remote_object_key(DS, id);
    let kind = || br.rebuild_catalog_record(DS, id).unwrap_err().kind();
    remote.set_offline(true).unwrap();
    assert_eq!(kind(), ErrorKind::Unavailable);
    remote.set_offline(false).unwrap();
    // One bad envelope: its address would be listed for bytes that are something else.
    remote
        .corrupt_current_byte(&key, PACK_HEADER_LEN + 90, 1)
        .unwrap();
    assert_eq!(kind(), ErrorKind::Corrupt);
    remote.delete_raw(&key).unwrap();
    assert_eq!(kind(), ErrorKind::Corrupt);
}

#[test]
fn a_repair_hold_does_not_count_as_a_reference() {
    let holds = Arc::new(super::gc::GcHolds::new());
    let a = ChunkAddress::from_bytes([1; 32]);
    let b = ChunkAddress::from_bytes([2; 32]);
    let _repair = holds.pin_repair(BTreeSet::from([a]), BTreeSet::from([1]));
    let _carve = holds.pin_carve_chunks(BTreeSet::from([b]));
    assert_eq!(holds.snapshot_held_chunks(), BTreeSet::from([a, b]));
    assert_eq!(holds.snapshot_referenced_chunks(), BTreeSet::from([b]));
}

/// The catalog gets a pack again when its content was replaced.
#[test]
fn a_replaced_pack_leaves_no_old_places() {
    let pack = |pack_id, n: u8| DrainedPack {
        pack_id,
        pack_len: 1000,
        pack_hash: [n; 32],
        etag: String::new(),
        chunks: vec![(ChunkAddress::from_bytes([n; 32]), 100, 10)],
    };
    let catalog = RemoteCatalog::new();
    catalog.insert(pack(5, 1)).unwrap();
    catalog.insert(pack(5, 2)).unwrap();
    let place = |n| {
        catalog
            .locate_chunk(ChunkAddress::from_bytes([n; 32]))
            .unwrap()
    };
    assert!(place(1).is_none() && place(2).is_some());
    // The older pack with the same chunk serves it again.
    catalog.insert(pack(4, 2)).unwrap();
    catalog.insert(pack(5, 1)).unwrap();
    assert_eq!(place(2).map(|c| c.pack_id), Some(4));
}
