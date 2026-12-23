// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Mohamed-DN and NeroFS contributors
// Additional permission under AGPL-3.0 section 7: NeroFS Plugin Exception 1.0 (LICENSE-EXCEPTION.md)

//! Helpers shared by the scrub, repair and `T-K1` tests.

use std::collections::BTreeSet;
use std::sync::Arc;
use std::time::Duration;

use nerofs_core::crypto::{
    AeadAlg, DomainKey, SealChunkParams, SecretKey, derive_domain_subkeys, seal_chunk,
};
use nerofs_core::id::{ChunkAddress, DatasetId, DomainId, KeyEpoch};
use nerofs_core::rand::{Rng, SeededRng};
use nerofs_core::time::ManualClock;
use nerofs_core::{Error, Result};

use super::remote::{RemoteStore, SimRemote};
use super::remote_tier::{DrainBacklog, DrainedPack, RemoteBridge, RemoteTierConfig};
use super::scrub::{ScrubBudget, ScrubFinding, ScrubTier};
use super::tier::{LocalTier, SimObject};

pub(super) const DS: DatasetId = DatasetId::from_bytes([0x25; 16]);
pub(super) const CAPACITY: u64 = 16 << 20;

/// Seals random plaintext of `len` bytes.
pub(super) fn envelope(
    rng: &mut SeededRng,
    encrypted: bool,
    domain: u8,
    len: usize,
) -> (ChunkAddress, Vec<u8>) {
    let mut plain = vec![0u8; len];
    rng.fill_bytes(&mut plain).unwrap();
    let domain_id = DomainId::from_bytes([domain; 16]);
    let key = DomainKey::from_secret(SecretKey::from_bytes([domain; 32]));
    let subkeys = derive_domain_subkeys(&key, domain_id, KeyEpoch::INITIAL).unwrap();
    let params = SealChunkParams {
        dataset_id: DS,
        domain_id,
        key_epoch: KeyEpoch::INITIAL,
        chunk_policy_id: 0,
        aead_alg: if encrypted {
            AeadAlg::Aes256GcmHkdfSha256
        } else {
            AeadAlg::None
        },
        subkeys: encrypted.then_some(&subkeys),
    };
    let (env, address, _tag) = seal_chunk(params, &plain, rng).unwrap();
    (address, env)
}

/// A tier whose packs are sealed only by `sync`.
pub(super) fn open_tier(packs: &SimObject) -> LocalTier<SimObject> {
    LocalTier::open_degraded(packs.clone(), DS, CAPACITY, 8 << 20).unwrap()
}

/// Seals `envelopes` into one pack and returns its id.
pub(super) fn seal_pack(tier: &LocalTier<SimObject>, envelopes: &[Vec<u8>]) -> u64 {
    for env in envelopes {
        tier.stage_chunk(env.clone()).unwrap();
    }
    tier.sync().unwrap();
    *tier.pack_ids().unwrap().last().unwrap()
}

/// A bridge without cache, so that every read reaches the store.
pub(super) fn bridge(remote: &SimRemote) -> RemoteBridge {
    bridge_to(Arc::new(remote.clone()))
}

pub(super) fn bridge_to(store: Arc<dyn RemoteStore>) -> RemoteBridge {
    RemoteBridge::new(
        store,
        Arc::new(ManualClock::new(1_700_000_000_000_000_000)),
        RemoteTierConfig {
            cache_bytes: 0,
            prefetch_chunks: 0,
            hydrate_local: false,
            allow_plaintext: true,
            offline_threshold: 1,
            offline_cooldown: Duration::ZERO,
        },
    )
}

/// Liveness check under which nothing dies.
pub(super) fn all_live(asked: &BTreeSet<ChunkAddress>) -> Result<BTreeSet<ChunkAddress>> {
    Ok(asked.clone())
}

/// For a dataset without writes that are not in the tier yet.
#[allow(clippy::unnecessary_wraps, reason = "has the type of ReservedBytes")]
pub(super) fn nothing_reserved() -> Result<u64> {
    Ok(0)
}

/// What a whole drain did.
#[derive(Debug)]
pub(super) struct Drained {
    pub(super) packs: Vec<DrainedPack>,
    /// Chunks left without a verified copy in the store.
    pub(super) blocked: BTreeSet<ChunkAddress>,
    pub(super) interrupted: Option<Error>,
}

/// Drains `live` in as many batches as it takes, without committing anything.
pub(super) fn drain(
    bridge: &RemoteBridge,
    tier: &LocalTier<SimObject>,
    live: &BTreeSet<ChunkAddress>,
) -> Drained {
    let mut backlog = DrainBacklog::new(live.clone());
    let mut packs = Vec::new();
    let mut interrupted = None;
    loop {
        let batch = bridge.drain_sealed_packs(tier, DS, &mut backlog).unwrap();
        packs.extend(batch.packs);
        interrupted = interrupted.or(batch.error);
        if !batch.more {
            break;
        }
    }
    Drained {
        packs,
        blocked: backlog.missing().clone(),
        interrupted,
    }
}

/// Drains everything indexed in `tier` and commits it to the catalog.
pub(super) fn drain_all(bridge: &RemoteBridge, tier: &LocalTier<SimObject>) {
    let live = tier
        .pack_summaries()
        .unwrap()
        .into_iter()
        .flat_map(|s| s.chunks)
        .map(|(address, _)| address)
        .collect();
    let done = drain(bridge, tier, &live);
    assert!(done.blocked.is_empty() && done.interrupted.is_none());
    bridge.commit_catalog(done.packs).unwrap();
}

/// A whole local pass, in steps of `max_bytes`.
pub(super) fn scrub_local(tier: &LocalTier<SimObject>, max_bytes: u64) -> Vec<ScrubFinding> {
    let mut findings = Vec::new();
    let mut cursor = Some(tier.begin_scrub().unwrap());
    while let Some(at) = cursor {
        let budget = ScrubBudget {
            max_bytes,
            ..ScrubBudget::default()
        };
        let step = tier.scrub_step(at, budget).unwrap();
        assert!(step.cache_bypassed);
        findings.extend(step.findings);
        assert_ne!(step.cursor, Some(at), "the pass must make progress");
        cursor = step.cursor;
    }
    assert!(findings.iter().all(|f| f.tier == ScrubTier::Local));
    findings
}

/// A whole deep or shallow remote pass, one object per step.
pub(super) fn scrub_remote(bridge: &RemoteBridge, deep: bool) -> Vec<ScrubFinding> {
    let budget = ScrubBudget {
        max_objects: 1,
        ..ScrubBudget::default()
    };
    let mut findings = Vec::new();
    let mut cursor = Some(bridge.begin_remote_scrub().unwrap());
    while let Some(at) = cursor {
        let step = if deep {
            bridge.scrub_deep_step(DS, at, budget).unwrap()
        } else {
            bridge.scrub_shallow_step(DS, at, budget).unwrap()
        };
        assert!(!step.paused);
        findings.extend(step.findings);
        cursor = step.cursor;
    }
    assert!(findings.iter().all(|f| f.tier == ScrubTier::Remote));
    findings
}
