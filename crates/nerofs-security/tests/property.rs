// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Mohamed-DN and NeroFS contributors
// Additional permission under AGPL-3.0 section 7: NeroFS Plugin Exception 1.0 (LICENSE-EXCEPTION.md)

//! Property test of zone classification (WP-MB1 ruling R-MB1-20, `MINI-BETA.md` T-L4): over
//! seeded random CIDR tables, `StaticFabric` agrees with a naive bit-by-bit reference, and it
//! refuses a table exactly when the reference finds two zones owning the same network.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    reason = "test helpers; a failure is a failed test"
)]

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};

use nerofs_core::config::ZoneConfig;
use nerofs_core::net::Cidr;
use nerofs_core::rand::{Rng, SeededRng};
use nerofs_security::{Fabric, FabricError, PeerInfo, StaticFabric};

const TABLES: u64 = 12_000;
const PEERS_PER_TABLE: usize = 16;
const SEED: u64 = 0x4D42_315F_5A4F_4E45;

type R = nerofs_core::Result<()>;

fn below(rng: &mut SeededRng, n: u64) -> nerofs_core::Result<u64> {
    Ok(rng.next_u64()? % n)
}

fn octets(ip: IpAddr) -> Vec<u8> {
    match ip {
        IpAddr::V4(a) => a.octets().to_vec(),
        IpAddr::V6(a) => a.octets().to_vec(),
    }
}

/// The first `bits` bits equal, compared one bit at a time.
fn same_prefix(a: &[u8], b: &[u8], bits: usize) -> bool {
    (0..bits).all(|i| {
        let (byte, bit) = (i / 8, 7 - i % 8);
        (a[byte] >> bit) & 1 == (b[byte] >> bit) & 1
    })
}

/// Naive reference: reduce a mapped address to IPv4, then the longest matching prefix.
fn reference(zones: &[ZoneConfig], peer: IpAddr) -> String {
    let peer_octets = match peer {
        IpAddr::V6(a) => {
            let o = a.octets();
            if o[..10].iter().all(|b| *b == 0) && o[10] == 0xff && o[11] == 0xff {
                o[12..].to_vec()
            } else {
                o.to_vec()
            }
        }
        IpAddr::V4(a) => a.octets().to_vec(),
    };
    let mut best: Option<(u8, &str)> = None;
    for zone in zones {
        for cidr in &zone.cidrs {
            let net = octets(cidr.addr());
            if net.len() != peer_octets.len()
                || !same_prefix(&net, &peer_octets, usize::from(cidr.prefix_len()))
            {
                continue;
            }
            if best.is_none_or(|(len, _)| cidr.prefix_len() > len) {
                best = Some((cidr.prefix_len(), zone.name.as_str()));
            }
        }
    }
    best.map_or_else(|| "unknown".to_owned(), |(_, n)| n.to_owned())
}

/// Whether two different zones own the same network.
fn reference_conflict(zones: &[ZoneConfig]) -> bool {
    for (i, a) in zones.iter().enumerate() {
        for b in &zones[i + 1..] {
            for ca in &a.cidrs {
                for cb in &b.cidrs {
                    if ca.prefix_len() == cb.prefix_len()
                        && octets(ca.addr()).len() == octets(cb.addr()).len()
                        && same_prefix(
                            &octets(ca.addr()),
                            &octets(cb.addr()),
                            usize::from(ca.prefix_len()),
                        )
                    {
                        return true;
                    }
                }
            }
        }
    }
    false
}

fn ip_from(v4: bool, v: u128) -> IpAddr {
    if v4 {
        IpAddr::V4(Ipv4Addr::from(v as u32))
    } else {
        IpAddr::V6(Ipv6Addr::from(v))
    }
}

fn width(v4: bool) -> u32 {
    if v4 { 32 } else { 128 }
}

/// Clears every bit after the first `prefix` bits (bit by bit, independent of `Cidr`).
fn clear_host_bits(v4: bool, value: u128, prefix: u32) -> u128 {
    let w = width(v4);
    let mut out = 0u128;
    for i in 0..w {
        let bit_from_top = i; // 0 = most significant of the w-bit value
        if bit_from_top < prefix {
            let shift = w - 1 - i;
            out |= value & (1u128 << shift);
        }
    }
    out
}

fn random_value(rng: &mut SeededRng, v4: bool) -> nerofs_core::Result<u128> {
    let hi = u128::from(rng.next_u64()?);
    let lo = u128::from(rng.next_u64()?);
    Ok(if v4 {
        lo & 0xffff_ffff
    } else {
        (hi << 64) | lo
    })
}

fn table(rng: &mut SeededRng) -> nerofs_core::Result<Vec<ZoneConfig>> {
    // Few seed addresses per family make nested and equal prefixes common.
    let mut seeds4 = Vec::new();
    let mut seeds6 = Vec::new();
    for _ in 0..3 {
        seeds4.push(random_value(rng, true)?);
        seeds6.push(random_value(rng, false)?);
    }
    let zone_count = 1 + below(rng, 6)?;
    let mut zones = Vec::new();
    for z in 0..zone_count {
        let mut cidrs = Vec::new();
        for _ in 0..(1 + below(rng, 4)?) {
            let v4 = below(rng, 2)? == 0;
            let w = u64::from(width(v4));
            let prefix = if below(rng, 3)? == 0 {
                below(rng, w + 1)?
            } else {
                // Short prefixes overlap often.
                below(rng, w / 3 + 1)?
            };
            let seeds = if v4 { &seeds4 } else { &seeds6 };
            let seed = seeds[usize::try_from(below(rng, 3)?).unwrap_or(0)];
            let base = if below(rng, 2)? == 0 {
                seed
            } else {
                // Same leading bits as the seed, then random.
                let keep = u32::try_from(below(rng, w)?).unwrap_or(0);
                let noise = random_value(rng, v4)?;
                clear_host_bits(v4, seed, keep) | (noise & !clear_host_bits(v4, u128::MAX, keep))
            };
            let net = clear_host_bits(v4, base, u32::try_from(prefix).unwrap_or(0));
            if let Ok(c) = Cidr::new(ip_from(v4, net), u8::try_from(prefix).unwrap_or(0)) {
                cidrs.push(c);
            }
        }
        if cidrs.is_empty() {
            continue;
        }
        let trusted = below(rng, 2)? == 0;
        zones.push(ZoneConfig::new(format!("z{z}"), trusted, cidrs));
    }
    Ok(zones)
}

fn peers(rng: &mut SeededRng, zones: &[ZoneConfig]) -> nerofs_core::Result<Vec<IpAddr>> {
    let mut out = Vec::new();
    for _ in 0..PEERS_PER_TABLE {
        let v4 = below(rng, 2)? == 0;
        let ip = match below(rng, 4)? {
            0 => ip_from(v4, random_value(rng, v4)?),
            _ if zones.is_empty() => ip_from(v4, random_value(rng, v4)?),
            kind => {
                // Edges of a table entry: first, last, one before the first, one past the last.
                let zone = &zones[usize::try_from(below(rng, zones.len() as u64)?).unwrap_or(0)];
                let c =
                    zone.cidrs[usize::try_from(below(rng, zone.cidrs.len() as u64)?).unwrap_or(0)];
                let v4 = c.is_ipv4();
                let first = match c.addr() {
                    IpAddr::V4(a) => u128::from(u32::from(a)),
                    IpAddr::V6(a) => u128::from(a),
                };
                let w = width(v4);
                let host = if c.prefix_len() == 0 {
                    if w == 128 {
                        u128::MAX
                    } else {
                        (1u128 << w) - 1
                    }
                } else {
                    (1u128 << (w - u32::from(c.prefix_len()))) - 1
                };
                let last = first | host;
                let max = if w == 128 {
                    u128::MAX
                } else {
                    (1u128 << w) - 1
                };
                let v = match kind {
                    1 => first,
                    2 => last,
                    _ => {
                        if below(rng, 2)? == 0 {
                            first.saturating_sub(1)
                        } else {
                            last.saturating_add(1).min(max)
                        }
                    }
                };
                ip_from(v4, v)
            }
        };
        out.push(ip);
        // The same IPv4 peer arriving on a dual-stack socket.
        if let IpAddr::V4(a) = ip
            && below(rng, 3)? == 0
        {
            out.push(IpAddr::V6(a.to_ipv6_mapped()));
        }
    }
    Ok(out)
}

#[test]
fn classification_agrees_with_the_reference_over_random_tables() -> R {
    let mut rng = SeededRng::new(SEED);
    let (mut conflicts, mut accepted, mut known, mut unknown, mut nested) =
        (0u64, 0u64, 0u64, 0u64, 0u64);
    for case in 0..TABLES {
        let zones = table(&mut rng)?;
        let expect_conflict = reference_conflict(&zones);
        match StaticFabric::new(&zones) {
            Err(FabricError::Ambiguous { .. }) => {
                assert!(
                    expect_conflict,
                    "case {case}: refused a table without conflict: {zones:?}"
                );
                conflicts += 1;
            }
            Err(other) => {
                return Err(nerofs_core::Error::new(
                    nerofs_core::ErrorKind::InvalidArgument,
                    format!("case {case}: unexpected error {other}"),
                ));
            }
            Ok(fabric) => {
                assert!(
                    !expect_conflict,
                    "case {case}: accepted a table with a conflict: {zones:?}"
                );
                accepted += 1;
                if zones.iter().flat_map(|z| &z.cidrs).count() > 1 {
                    nested += 1;
                }
                for ip in peers(&mut rng, &zones)? {
                    let got = fabric.classify(&PeerInfo::new(
                        SocketAddr::from(([10, 0, 0, 1], 2049)),
                        SocketAddr::new(ip, 40000),
                    ));
                    let want = reference(&zones, ip);
                    assert_eq!(&*got.name, want.as_str(), "case {case}: {ip} in {zones:?}");
                    if want == "unknown" {
                        assert!(got.is_unknown() && !got.trusted);
                        unknown += 1;
                    } else {
                        let trusted = zones
                            .iter()
                            .find(|z| z.name == want)
                            .is_some_and(|z| z.trusted);
                        assert_eq!(got.trusted, trusted, "case {case}: {ip}");
                        known += 1;
                    }
                }
            }
        }
    }
    // The generator really exercises both outcomes (a vacuous test would pass trivially).
    assert!(conflicts > 100, "only {conflicts} conflicting tables");
    assert!(accepted > 5_000, "only {accepted} accepted tables");
    assert!(nested > 3_000, "only {nested} multi-prefix tables");
    assert!(
        known > 20_000 && unknown > 5_000,
        "known {known}, unknown {unknown}"
    );
    Ok(())
}
