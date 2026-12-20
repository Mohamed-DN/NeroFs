// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Mohamed-DN and NeroFS contributors
// Additional permission under AGPL-3.0 section 7: NeroFS Plugin Exception 1.0 (LICENSE-EXCEPTION.md)

//! Zone classification: the [`Fabric`] seam and [`StaticFabric`] (config-only CIDR rules).

use std::collections::BTreeMap;
use std::fmt;
use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;

use nerofs_core::config::{UNKNOWN_ZONE, ZoneConfig};
use nerofs_core::net::{Cidr, canonical};

/// The zone a peer belongs to and whether the admin marked it trusted.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ZoneInfo {
    /// Zone name; [`UNKNOWN_ZONE`] for a peer no rule matched.
    pub name: Arc<str>,
    /// Whether the admin marked the zone trusted (never true for `unknown`).
    pub trusted: bool,
}

impl ZoneInfo {
    /// The zone of a peer no rule matched: named `unknown`, not trusted, bindable by nothing.
    #[must_use]
    pub fn unknown() -> Self {
        Self {
            name: Arc::from(UNKNOWN_ZONE),
            trusted: false,
        }
    }

    /// Whether this is the `unknown` zone.
    #[must_use]
    pub fn is_unknown(&self) -> bool {
        &*self.name == UNKNOWN_ZONE
    }
}

/// What the network gate knows about a connection before it reads anything: both ends of the
/// accepted socket. The local address tells a fabric which interface or network the peer arrived
/// on; the peer address carries the IPv6 scope id.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub struct PeerInfo {
    /// The address the connection was accepted on.
    pub local: SocketAddr,
    /// The peer's socket address (scope id included for IPv6).
    pub peer: SocketAddr,
}

impl PeerInfo {
    /// A connection from `peer` to `local`.
    #[must_use]
    pub const fn new(local: SocketAddr, peer: SocketAddr) -> Self {
        Self { local, peer }
    }

    /// The peer's IP address with an IPv4-mapped IPv6 form reduced to IPv4.
    #[must_use]
    pub fn peer_ip(&self) -> IpAddr {
        canonical(self.peer.ip())
    }

    /// The IPv6 scope id of the peer (0 for IPv4 or when absent).
    #[must_use]
    pub const fn peer_scope_id(&self) -> u32 {
        match self.peer {
            SocketAddr::V6(v6) => v6.scope_id(),
            SocketAddr::V4(_) => 0,
        }
    }
}

/// Classifies the address of a connecting peer into a zone.
///
/// The one seam between the network gate and a fabric: `StaticFabric` (config-only CIDR rules)
/// today, `NeroNetFabric` in Phase 4 (`docs/NERONET_INTEGRATION.md`). It takes the two socket
/// addresses and nothing else, so an implementation cannot read from the connection; it must answer without
/// blocking (no I/O on the accept path).
pub trait Fabric: Send + Sync + fmt::Debug {
    /// The zone of `peer`. An address the fabric cannot place is [`ZoneInfo::unknown`].
    fn classify(&self, conn: &PeerInfo) -> ZoneInfo;
}

/// Why a [`StaticFabric`] could not be built.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum FabricError {
    /// Two different zones list the same network (equal prefix length), so the longest-prefix rule
    /// cannot choose.
    Ambiguous {
        /// First zone.
        first: String,
        /// Second zone.
        second: String,
        /// The shared network.
        cidr: Cidr,
    },
    /// A zone uses the reserved name `unknown`.
    ReservedName,
    /// A listener binding has no zone or names `unknown`.
    BadBinding(String),
}

impl fmt::Display for FabricError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Ambiguous {
                first,
                second,
                cidr,
            } => write!(
                f,
                "zones \"{first}\" and \"{second}\" both list {cidr}; equal prefixes of different zones are ambiguous"
            ),
            Self::ReservedName => write!(f, "\"{UNKNOWN_ZONE}\" is a reserved zone name"),
            Self::BadBinding(message) => f.write_str(message),
        }
    }
}

impl std::error::Error for FabricError {}

#[derive(Debug)]
struct Rule {
    cidr: Cidr,
    zone: ZoneInfo,
}

/// A [`Fabric`] made of the `[[zone]]` rules of the config file.
///
/// The most specific (longest) matching prefix wins. An IPv4-mapped IPv6 peer is classified as
/// its IPv4 address. A peer no prefix matches is in the `unknown` zone. IPv6 scope ids do not
/// exist in an [`IpAddr`], so a link-local peer is matched on its address alone.
#[derive(Debug)]
pub struct StaticFabric {
    /// Sorted by prefix length, longest first; the first match is the most specific.
    rules: Vec<Rule>,
    unknown: ZoneInfo,
}

impl StaticFabric {
    /// Builds the fabric from the zone tables.
    ///
    /// # Errors
    ///
    /// [`FabricError::Ambiguous`] when two different zones list the same network;
    /// [`FabricError::ReservedName`] for a zone called `unknown`. (`Config::validate` refuses both
    /// first; this is the same check for a caller that builds zones in code.)
    pub fn new(zones: &[ZoneConfig]) -> Result<Self, FabricError> {
        let mut owner: BTreeMap<(bool, IpAddr, u8), Arc<str>> = BTreeMap::new();
        let mut rules = Vec::new();
        for zone in zones {
            if zone.name == UNKNOWN_ZONE {
                return Err(FabricError::ReservedName);
            }
            let info = ZoneInfo {
                name: Arc::from(zone.name.as_str()),
                trusted: zone.trusted,
            };
            for cidr in &zone.cidrs {
                let key = (cidr.is_ipv4(), cidr.addr(), cidr.prefix_len());
                match owner.get(&key) {
                    Some(other) if **other != *zone.name => {
                        return Err(FabricError::Ambiguous {
                            first: other.to_string(),
                            second: zone.name.clone(),
                            cidr: *cidr,
                        });
                    }
                    Some(_) => continue,
                    None => {
                        owner.insert(key, Arc::clone(&info.name));
                    }
                }
                rules.push(Rule {
                    cidr: *cidr,
                    zone: info.clone(),
                });
            }
        }
        rules.sort_by_key(|r| std::cmp::Reverse(r.cidr.prefix_len()));
        Ok(Self {
            rules,
            unknown: ZoneInfo::unknown(),
        })
    }

    /// Number of prefix rules (after removing duplicates).
    #[must_use]
    pub fn rule_count(&self) -> usize {
        self.rules.len()
    }
}

impl Fabric for StaticFabric {
    fn classify(&self, conn: &PeerInfo) -> ZoneInfo {
        let peer = conn.peer_ip();
        self.rules
            .iter()
            .find(|r| r.cidr.contains(peer))
            .map_or_else(|| self.unknown.clone(), |r| r.zone.clone())
    }
}

#[cfg(test)]
mod tests {
    use std::net::{IpAddr, SocketAddr};

    use nerofs_core::config::ZoneConfig;
    use nerofs_core::net::Cidr;

    use super::{Fabric, FabricError, PeerInfo, StaticFabric, ZoneInfo};

    fn zone(name: &str, trusted: bool, cidrs: &[&str]) -> ZoneConfig {
        ZoneConfig::new(
            name,
            trusted,
            cidrs.iter().map(|c| Cidr::parse(c).unwrap()).collect(),
        )
    }

    fn info(ip: &str) -> PeerInfo {
        let ip: IpAddr = ip.parse().unwrap();
        PeerInfo::new(
            SocketAddr::from(([127, 0, 0, 1], 2049)),
            SocketAddr::new(ip, 40000),
        )
    }

    fn name(f: &StaticFabric, ip: &str) -> String {
        f.classify(&info(ip)).name.to_string()
    }

    #[test]
    fn most_specific_prefix_wins() {
        let f = StaticFabric::new(&[
            zone("corp", false, &["198.51.100.0/24"]),
            zone("lab", true, &["198.51.100.0/25"]),
            zone("rack", false, &["198.51.100.0/28", "2001:db8::/32"]),
            zone("host", true, &["198.51.100.3/32"]),
        ])
        .unwrap();
        assert_eq!(name(&f, "198.51.100.200"), "corp");
        assert_eq!(name(&f, "198.51.100.64"), "lab");
        assert_eq!(name(&f, "198.51.100.9"), "rack");
        assert_eq!(name(&f, "198.51.100.3"), "host");
        assert_eq!(name(&f, "2001:db8::1"), "rack");
        assert!(f.classify(&info("198.51.100.3")).trusted);
        assert!(!f.classify(&info("198.51.100.4")).trusted);
    }

    #[test]
    fn order_of_the_tables_does_not_matter() {
        let a = zone("big", false, &["198.51.100.0/24"]);
        let b = zone("small", true, &["198.51.100.0/25"]);
        let f1 = StaticFabric::new(&[a.clone(), b.clone()]).unwrap();
        let f2 = StaticFabric::new(&[b, a]).unwrap();
        for ip in ["198.51.100.1", "198.51.100.200", "203.0.113.1"] {
            assert_eq!(name(&f1, ip), name(&f2, ip), "{ip}");
        }
    }

    #[test]
    fn unmatched_peers_are_unknown_and_untrusted() {
        let f = StaticFabric::new(&[zone("lan", true, &["192.0.2.0/24"])]).unwrap();
        let z = f.classify(&info("8.8.8.8"));
        assert!(z.is_unknown() && !z.trusted);
        assert_eq!(z, ZoneInfo::unknown());
        assert!(f.classify(&info("2001:db8::1")).is_unknown());
        let empty = StaticFabric::new(&[]).unwrap();
        assert!(empty.classify(&info("127.0.0.1")).is_unknown());
        assert_eq!(empty.rule_count(), 0);
    }

    #[test]
    fn mapped_ipv6_is_classified_as_ipv4() {
        let f = StaticFabric::new(&[
            zone("lan", true, &["192.0.2.0/24"]),
            zone("v6", false, &["::/0"]),
        ])
        .unwrap();
        assert_eq!(name(&f, "::ffff:192.0.2.7"), "lan");
        // A mapped peer matches no IPv6 rule, not even ::/0.
        assert_eq!(name(&f, "::ffff:198.51.100.1"), "unknown");
        assert_eq!(name(&f, "2001:db8::1"), "v6");
    }

    #[test]
    fn link_local_peers_match_on_the_address() {
        let f = StaticFabric::new(&[zone("ll", false, &["fe80::/10"])]).unwrap();
        assert_eq!(name(&f, "fe80::1"), "ll");
        assert_eq!(name(&f, "febf::1"), "ll");
        assert_eq!(name(&f, "fec0::1"), "unknown");
    }

    #[test]
    fn equal_networks_in_two_zones_are_refused() {
        let e = StaticFabric::new(&[
            zone("a", false, &["198.51.100.0/24"]),
            zone("b", false, &["198.51.100.0/24"]),
        ])
        .unwrap_err();
        assert!(matches!(e, FabricError::Ambiguous { .. }), "{e}");
        assert!(e.to_string().contains("ambiguous"), "{e}");
        // The same network twice in one zone is only redundant.
        let f = StaticFabric::new(&[zone("a", false, &["198.51.100.0/24", "198.51.100.0/24"])])
            .unwrap();
        assert_eq!(f.rule_count(), 1);
    }

    #[test]
    fn the_name_unknown_is_reserved() {
        let e = StaticFabric::new(&[zone("unknown", true, &["198.51.100.0/24"])]).unwrap_err();
        assert_eq!(e, FabricError::ReservedName);
    }
}
