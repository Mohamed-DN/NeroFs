// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Mohamed-DN and NeroFS contributors
// Additional permission under AGPL-3.0 section 7: NeroFS Plugin Exception 1.0 (LICENSE-EXCEPTION.md)

//! Seeded `T-K1` harness for local packs and remote objects at storage level (WP-2.5b §10.1).
//!
//! Every seed fixes its whole case: damage kind, redundancy, encryption, and whether the damage
//! happens in a running process or at rest. 72 consecutive seeds cover each combination once.
//! `NEROFS_TK1_CASES` sets the number of cases per tier and `NEROFS_TK1_SEED` the first seed, so a
//! failure is repeated with the printed seed and one case.
//!
//! The harness decides by itself which chunks a damage destroys, from the raw bytes. It then
//! requires that no read returns a wrong byte, that the damage is detected, that everything with a
//! second copy is healed and a second scrub is clean, and that otherwise exactly the destroyed live
//! chunks are reported as lost. A draw that changes no live data, or that leaves no chunk to damage
//! in the other copy, is drawn again and not counted.

use std::collections::{BTreeMap, BTreeSet};

use nerofs_core::id::ChunkAddress;
use nerofs_core::rand::{Rng, SeededRng};

use super::damage::{DAMAGE_BLOCK, RawDamage};
use super::pack::PackBuilder;
use super::remote::{RemoteStore, SimRemote};
use super::remote_object::{encode_remote_object, remote_object_key};
use super::remote_tier::RemoteBridge;
use super::salvage::verified_span;
use super::scrub::{ScrubFinding, ScrubVerdict};
use super::testkit::{
    DS, all_live, bridge, drain_all, envelope, nothing_reserved, open_tier, scrub_local,
    scrub_remote, seal_pack,
};
use super::tier::{ChunkSpan, LocalTier, PackBackend, SimObject};

const DEFAULT_CASES: u64 = 72;
const DEFAULT_SEED: u64 = 0x25B_0000;
/// Chunks in the pack under test; the first two are dead.
const CHUNKS: usize = 6;
const DEAD: usize = 2;
const TARGET: u64 = 1;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Kind {
    BitFlip,
    ByteRun,
    ZeroBlock,
    Truncate,
    Swap,
    Older,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Redundancy {
    /// The other tier has a good copy.
    Good,
    /// There is no other copy.
    None,
    /// The other tier has a copy that is damaged in a different chunk.
    Split,
}

#[derive(Debug, Clone, Copy)]
struct Plan {
    kind: Kind,
    redundancy: Redundancy,
    encrypted: bool,
    /// Local cases only: the tier is opened again after the damage.
    at_rest: bool,
}

impl Plan {
    fn of(seed: u64) -> Self {
        Self {
            kind: match seed % 6 {
                0 => Kind::BitFlip,
                1 => Kind::ByteRun,
                2 => Kind::ZeroBlock,
                3 => Kind::Truncate,
                4 => Kind::Swap,
                _ => Kind::Older,
            },
            redundancy: match seed / 6 % 3 {
                0 => Redundancy::Good,
                1 => Redundancy::None,
                _ => Redundancy::Split,
            },
            encrypted: seed / 18 % 2 == 1,
            at_rest: seed / 36 % 2 == 1,
        }
    }
}

/// Names the case if any assertion or unwrap in it panics.
struct Context {
    tier: &'static str,
    seed: u64,
    plan: Plan,
}

impl Drop for Context {
    fn drop(&mut self) {
        if std::thread::panicking() {
            eprintln!(
                "T-K1 {} case failed: NEROFS_TK1_SEED={} NEROFS_TK1_CASES=1 ({:?})",
                self.tier, self.seed, self.plan
            );
        }
    }
}

fn from_env(name: &str, default: u64) -> u64 {
    std::env::var(name).map_or(default, |v| v.parse().unwrap())
}

fn run(tier: &'static str, case: fn(u64, Plan) -> u64) {
    let first = from_env("NEROFS_TK1_SEED", DEFAULT_SEED);
    let cases = from_env("NEROFS_TK1_CASES", DEFAULT_CASES);
    let mut redrawn = 0;
    for seed in first..first + cases {
        let plan = Plan::of(seed);
        let _context = Context { tier, seed, plan };
        redrawn += case(seed, plan);
    }
    eprintln!("T-K1 {tier}: {cases} cases from seed {first}, {redrawn} draws discarded");
}

fn below(rng: &mut SeededRng, n: usize) -> usize {
    (rng.next_u64().unwrap() % n as u64) as usize
}

/// One dataset: pack [`TARGET`] with live and dead chunks, and a second, healthy pack.
struct World {
    rng: SeededRng,
    packs: SimObject,
    remote: SimRemote,
    tier: LocalTier<SimObject>,
    bridge: RemoteBridge,
    /// Envelopes of every live chunk.
    live: BTreeMap<ChunkAddress, Vec<u8>>,
    /// Spans of the target pack, by offset.
    spans: Vec<ChunkSpan>,
    /// Valid envelopes that do not belong into the target pack.
    strangers: Vec<Vec<u8>>,
}

impl World {
    fn new(seed: u64, plan: Plan, drained: bool) -> Self {
        let mut rng = SeededRng::new(seed);
        // Equal lengths let a swapped envelope fit its slot exactly.
        let fixed = 1500;
        let mut seal = |domain: u8| {
            let len = match plan.kind {
                Kind::Swap => fixed,
                _ => 300 + below(&mut rng, 3000),
            };
            envelope(&mut rng, plan.encrypted, domain, len)
        };
        let target: Vec<_> = (0..CHUNKS).map(|_| seal(1)).collect();
        let second: Vec<_> = (0..2).map(|_| seal(1)).collect();
        let mut strangers = vec![seal(2).1];
        strangers.extend(second.iter().map(|i| i.1.clone()));

        let packs = SimObject::new();
        let remote = SimRemote::new();
        let tier = open_tier(&packs);
        for items in [&target, &second] {
            let envs: Vec<_> = items.iter().map(|i| i.1.clone()).collect();
            seal_pack(&tier, &envs);
        }
        let bridge = bridge(&remote);
        if drained {
            drain_all(&bridge, &tier);
            assert_eq!(bridge.catalog().pack_ids().unwrap().len(), 2);
        }
        let spans = tier.sealed_pack(TARGET).unwrap().unwrap().spans;
        assert_eq!(spans.len(), CHUNKS);
        Self {
            rng,
            packs,
            remote,
            tier,
            bridge,
            live: target.into_iter().skip(DEAD).chain(second).collect(),
            spans,
            strangers,
        }
    }

    fn live_set(&self) -> BTreeSet<ChunkAddress> {
        self.live.keys().copied().collect()
    }

    /// A random damage of `kind` for `image`, which starts with the target pack.
    fn draw(&mut self, kind: Kind, image: &[u8], remote: bool) -> RawDamage {
        let rng = &mut self.rng;
        match kind {
            Kind::BitFlip => RawDamage::BitFlip {
                offset: below(rng, image.len()),
                mask: 1 << below(rng, 8),
            },
            Kind::ByteRun => {
                let mut bytes = vec![0; 1 + below(rng, 64)];
                rng.fill_bytes(&mut bytes).unwrap();
                RawDamage::ByteRun {
                    offset: below(rng, image.len()),
                    bytes,
                }
            }
            Kind::ZeroBlock => {
                let block = below(rng, image.len().div_ceil(DAMAGE_BLOCK));
                RawDamage::ZeroBlock {
                    offset: block * DAMAGE_BLOCK,
                }
            }
            Kind::Truncate => RawDamage::Truncate {
                len: below(rng, image.len()),
            },
            Kind::Swap => {
                let (_, offset, _) = self.spans[below(rng, CHUNKS)];
                let pick = below(rng, CHUNKS + self.strangers.len());
                let item = match self.spans.get(pick) {
                    Some(&(_, at, len)) => image[at as usize..at as usize + len as usize].to_vec(),
                    None => self.strangers[pick - CHUNKS].clone(),
                };
                RawDamage::SwapItem {
                    offset: offset as usize,
                    item,
                }
            }
            Kind::Older => {
                // The pack as it would have been with only its first chunks.
                let mut older = PackBuilder::new(DS, TARGET);
                let keep = 1 + below(rng, CHUNKS - 1);
                for &(_, at, len) in &self.spans[..keep] {
                    older
                        .push(&image[at as usize..at as usize + len as usize])
                        .unwrap();
                }
                let (pack, _) = older.finish().unwrap();
                RawDamage::OlderVersion {
                    image: if remote {
                        encode_remote_object(DS, TARGET, &pack).unwrap().0
                    } else {
                        pack
                    },
                }
            }
        }
    }

    /// Live chunks of the target pack that `image` no longer provides: at their offset for a reader
    /// that knows the index, or anywhere for one that has to look for them.
    fn lost(&self, image: &[u8], anywhere: bool) -> BTreeSet<ChunkAddress> {
        self.spans
            .iter()
            .filter(|&&(address, offset, length)| {
                let Some(env) = self.live.get(&address) else {
                    return false;
                };
                if anywhere {
                    !image.windows(env.len()).any(|w| w == env.as_slice())
                } else {
                    verified_span(image, address, offset, length).is_none()
                }
            })
            .map(|s| s.0)
            .collect()
    }

    /// Whether a byte outside the dead chunks differs.
    fn touches_live(&self, before: &[u8], after: &[u8]) -> bool {
        before.len() != after.len()
            || before.iter().zip(after).enumerate().any(|(i, (a, b))| {
                a != b
                    && !self.spans.iter().any(|&(address, offset, length)| {
                        let from = offset as usize;
                        !self.live.contains_key(&address)
                            && (from..from + length as usize).contains(&i)
                    })
            })
    }

    /// Draws until the damage counts. Returns it, the chunks it destroys, and the discarded draws.
    fn damage(
        &mut self,
        plan: Plan,
        image: &[u8],
        remote: bool,
    ) -> (RawDamage, BTreeSet<ChunkAddress>, u64) {
        let anywhere = plan.at_rest && !remote;
        for discarded in 0..10_000 {
            let damage = self.draw(plan.kind, image, remote);
            let mut after = image.to_vec();
            if !damage.apply(&mut after) || !self.touches_live(image, &after) {
                continue;
            }
            let lost = self.lost(&after, anywhere);
            // An older pack that still has every live chunk loses nothing.
            if plan.kind == Kind::Older && lost.is_empty() {
                continue;
            }
            if plan.redundancy == Redundancy::Split && self.survivor(&lost).is_none() {
                continue;
            }
            return (damage, lost, discarded);
        }
        unreachable!("no draw changed live data");
    }

    /// A live chunk of the target pack outside `lost`, to damage in the other copy.
    fn survivor(&self, lost: &BTreeSet<ChunkAddress>) -> Option<ChunkSpan> {
        self.spans
            .iter()
            .copied()
            .find(|s| self.live.contains_key(&s.0) && !lost.contains(&s.0))
    }

    fn flip_in(&mut self, span: ChunkSpan) -> RawDamage {
        RawDamage::BitFlip {
            offset: span.1 as usize + below(&mut self.rng, span.2 as usize),
            mask: 1 << below(&mut self.rng, 8),
        }
    }

    /// Reads every live chunk through `tier` and the remote. Never a wrong byte; `lost` chunks fail
    /// and, if `complete`, all others succeed.
    fn check_reads(
        &self,
        tier: &LocalTier<SimObject>,
        lost: &BTreeSet<ChunkAddress>,
        complete: bool,
    ) {
        for (&address, want) in &self.live {
            if let Ok(Some(got)) = tier.get_chunk_if_present(address) {
                assert!(got == *want, "unverified bytes from the local tier");
            }
            match self.bridge.get_chunk(tier, DS, address, &[]) {
                Ok(got) => {
                    assert!(got == *want, "unverified bytes");
                    assert!(!lost.contains(&address), "a destroyed chunk was served");
                }
                Err(e) => assert!(
                    lost.contains(&address) || !complete,
                    "readable chunk failed: {e}"
                ),
            }
        }
    }

    /// Live chunks that no tier claims to have.
    fn absent(&self) -> BTreeSet<ChunkAddress> {
        self.live
            .keys()
            .copied()
            .filter(|&a| {
                !self.tier.has_chunk(a) && !self.bridge.catalog().contains_chunk(a).unwrap()
            })
            .collect()
    }

    fn scrub_local(&self) -> Vec<ScrubFinding> {
        let mut found = scrub_local(&self.tier, 4096);
        found.extend(self.bridge.check_local_catalog(&self.tier).unwrap());
        found
    }

    fn repair_local(&self, lost: &BTreeSet<ChunkAddress>) {
        let done = self
            .bridge
            .repair_local_pack(
                &self.tier,
                DS,
                TARGET,
                &self.live_set(),
                &all_live,
                &nothing_reserved,
            )
            .unwrap();
        assert!(done.unavailable.is_empty() && done.unstable.is_empty() && !done.incomplete);
        let mut reported: BTreeSet<_> = done.unrecoverable.iter().copied().collect();
        reported.extend(self.absent());
        assert_eq!(&reported, lost, "exactly the destroyed chunks are reported");
        if done.source_removable() {
            self.tier.remove_packs(&[TARGET]).unwrap();
            assert!(self.scrub_local().is_empty(), "second local scrub");
        } else {
            assert!(self.packs.list_packs().unwrap().contains(&TARGET));
            assert!(!self.scrub_local().is_empty(), "still reported");
        }
    }

    fn repair_remote(&self, lost: &BTreeSet<ChunkAddress>) {
        let fixed = self
            .bridge
            .repair_remote_pack(&self.tier, DS, TARGET, &self.live_set(), &all_live)
            .unwrap();
        assert!(!fixed.unstable);
        assert_eq!(
            &fixed.unrecoverable.iter().copied().collect::<BTreeSet<_>>(),
            lost,
            "exactly the destroyed chunks are reported"
        );
        if lost.is_empty() {
            assert_eq!(fixed.removed, vec![TARGET]);
            self.bridge
                .catalog()
                .apply_gc(fixed.added.into_iter().collect(), &fixed.removed)
                .unwrap();
            self.bridge.delete_packs(DS, &fixed.removed).unwrap();
            assert!(
                scrub_remote(&self.bridge, true).is_empty(),
                "second remote scrub"
            );
        } else {
            assert!(fixed.added.is_none() && fixed.removed.is_empty());
            assert!(is_reported(&scrub_remote(&self.bridge, true)));
        }
    }
}

fn is_reported(found: &[ScrubFinding]) -> bool {
    found
        .iter()
        .any(|f| f.pack_id == TARGET && f.verdict == ScrubVerdict::Damaged)
}

fn local_case(seed: u64, plan: Plan) -> u64 {
    let has_remote = plan.redundancy != Redundancy::None;
    let mut w = World::new(seed, plan, has_remote);
    let image = w.packs.read_pack(TARGET).unwrap();
    let (damage, destroyed, discarded) = w.damage(plan, &image, false);
    assert!(w.packs.inject(TARGET, &damage).unwrap());
    if plan.redundancy == Redundancy::Split {
        let span = w.survivor(&destroyed).unwrap();
        let flip = w.flip_in(span);
        assert!(
            w.remote
                .inject(&remote_object_key(DS, TARGET), &flip)
                .unwrap()
        );
    }
    if plan.at_rest {
        w.tier = open_tier(&w.packs);
    }
    let lost = if has_remote {
        BTreeSet::new()
    } else {
        destroyed
    };

    // A quarantined pack serves nothing before it is salvaged.
    let complete = !plan.at_rest || plan.redundancy == Redundancy::Good;
    w.check_reads(&w.tier, &lost, complete);
    assert!(
        is_reported(&w.scrub_local()) || !w.absent().is_empty(),
        "local damage not detected: {damage:?}"
    );
    w.repair_local(&lost);
    if plan.redundancy == Redundancy::Split {
        assert!(is_reported(&scrub_remote(&w.bridge, true)));
        w.repair_remote(&BTreeSet::new());
    }
    w.check_reads(&w.tier, &lost, true);
    discarded
}

fn remote_case(seed: u64, plan: Plan) -> u64 {
    let mut w = World::new(seed, plan, true);
    let key = remote_object_key(DS, TARGET);
    let image = w.remote.get_object(&key).unwrap();
    let (damage, destroyed, discarded) = w.damage(plan, &image, true);
    assert!(w.remote.inject(&key, &damage).unwrap());
    match plan.redundancy {
        Redundancy::Good => {}
        Redundancy::None => {
            w.packs.delete_pack_raw(TARGET).unwrap();
            w.tier = open_tier(&w.packs);
        }
        Redundancy::Split => {
            let span = w.survivor(&destroyed).unwrap();
            let flip = w.flip_in(span);
            assert!(w.packs.inject(TARGET, &flip).unwrap());
        }
    }

    // Read with nothing local, so that every byte comes from the damaged object.
    let far = open_tier(&SimObject::new());
    w.check_reads(&far, &destroyed, true);
    assert!(
        is_reported(&scrub_remote(&w.bridge, true)),
        "remote damage not detected: {damage:?}"
    );
    let lost = if plan.redundancy == Redundancy::None {
        destroyed
    } else {
        BTreeSet::new()
    };
    w.repair_remote(&lost);
    if plan.redundancy == Redundancy::Split {
        assert!(is_reported(&w.scrub_local()));
        w.repair_local(&BTreeSet::new());
    }
    w.check_reads(&far, &lost, true);
    w.check_reads(&w.tier, &lost, true);
    discarded
}

#[test]
fn object_tk1_local_packs() {
    run("local", local_case);
}

#[test]
fn object_tk1_remote_objects() {
    run("remote", remote_case);
}
