// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Mohamed-DN and NeroFS contributors
// Additional permission under AGPL-3.0 section 7: NeroFS Plugin Exception 1.0 (LICENSE-EXCEPTION.md)

//! Network prefixes for zone rules (ADR-0008, `docs/CONFIGURATION.md`).
//!
//! [`Cidr`] is a strict `address/prefix` value: the prefix is explicit, host bits must be zero
//! (a typo must not silently widen a trusted zone, TM-NW-02), IPv6 zone ids and IPv4-mapped IPv6
//! networks are refused. The type does no I/O; it is parsed by the config decoder and used by the
//! network gate (`nerofs-security`).

use std::fmt;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::str::FromStr;

use serde::{Deserialize, Deserializer};

/// Why a CIDR string was refused.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CidrError(String);

impl CidrError {
    fn new(message: impl Into<String>) -> Self {
        Self(message.into())
    }
}

impl fmt::Display for CidrError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for CidrError {}

/// A network prefix: an address with the number of leading bits that count.
///
/// Invariants: `prefix_len` is at most 32 (IPv4) or 128 (IPv6); every bit of the address after the
/// prefix is zero; an IPv6 network is never an IPv4-mapped one (`::ffff:0:0/96` and below).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct Cidr {
    addr: IpAddr,
    prefix_len: u8,
}

impl Cidr {
    /// Parses `address/prefix`.
    ///
    /// # Errors
    ///
    /// A [`CidrError`] naming the problem: missing or non-numeric prefix, prefix out of range,
    /// host bits set, an IPv6 zone id, an IPv4-mapped IPv6 network, or an unparsable address.
    pub fn parse(text: &str) -> Result<Self, CidrError> {
        let Some((addr_text, prefix_text)) = text.split_once('/') else {
            return Err(CidrError::new(format!(
                "`{text}` has no prefix length (write address/prefix, for example 192.168.1.0/24, or /32 for one host)"
            )));
        };
        if addr_text.contains('%') {
            return Err(CidrError::new(format!(
                "`{text}`: IPv6 zone ids are not supported in CIDR rules"
            )));
        }
        let addr = IpAddr::from_str(addr_text)
            .map_err(|_| CidrError::new(format!("`{text}`: `{addr_text}` is not an IP address")))?;
        if prefix_text.is_empty()
            || prefix_text.len() > 3
            || !prefix_text.bytes().all(|b| b.is_ascii_digit())
            || (prefix_text.len() > 1 && prefix_text.starts_with('0'))
        {
            return Err(CidrError::new(format!(
                "`{text}`: `{prefix_text}` is not a prefix length"
            )));
        }
        let prefix_len: u8 = prefix_text.parse().map_err(|_| {
            CidrError::new(format!("`{text}`: `{prefix_text}` is not a prefix length"))
        })?;
        Self::new(addr, prefix_len).map_err(|e| CidrError::new(format!("`{text}`: {}", e.0)))
    }

    /// Builds a prefix from parts, with the checks of [`Cidr::parse`].
    ///
    /// # Errors
    ///
    /// As [`Cidr::parse`].
    pub fn new(addr: IpAddr, prefix_len: u8) -> Result<Self, CidrError> {
        let max = match addr {
            IpAddr::V4(_) => 32,
            IpAddr::V6(_) => 128,
        };
        if prefix_len > max {
            return Err(CidrError::new(format!(
                "prefix length {prefix_len} is larger than {max}"
            )));
        }
        if let IpAddr::V6(v6) = addr
            && v6.to_ipv4_mapped().is_some()
        {
            return Err(CidrError::new(
                "IPv4-mapped IPv6 networks are not allowed (write the IPv4 network; mapped peers are classified as IPv4)",
            ));
        }
        let masked = match addr {
            IpAddr::V4(a) => IpAddr::V4(Ipv4Addr::from(u32::from(a) & mask4(prefix_len))),
            IpAddr::V6(a) => IpAddr::V6(Ipv6Addr::from(u128::from(a) & mask6(prefix_len))),
        };
        if masked != addr {
            return Err(CidrError::new(format!(
                "host bits are set (did you mean {masked}/{prefix_len}?)"
            )));
        }
        Ok(Self { addr, prefix_len })
    }

    /// The network address (host bits zero).
    #[must_use]
    pub const fn addr(&self) -> IpAddr {
        self.addr
    }

    /// Number of leading bits that count.
    #[must_use]
    pub const fn prefix_len(&self) -> u8 {
        self.prefix_len
    }

    /// `true` for an IPv4 prefix.
    #[must_use]
    pub const fn is_ipv4(&self) -> bool {
        matches!(self.addr, IpAddr::V4(_))
    }

    /// Whether `ip` is inside this prefix. An IPv4-mapped IPv6 address is first reduced to its
    /// IPv4 form, so it matches IPv4 prefixes and never an IPv6 one; families never match across.
    #[must_use]
    pub fn contains(&self, ip: IpAddr) -> bool {
        match (self.addr, canonical(ip)) {
            (IpAddr::V4(net), IpAddr::V4(a)) => {
                u32::from(a) & mask4(self.prefix_len) == u32::from(net)
            }
            (IpAddr::V6(net), IpAddr::V6(a)) => {
                u128::from(a) & mask6(self.prefix_len) == u128::from(net)
            }
            _ => false,
        }
    }
}

/// An address with an IPv4-mapped IPv6 form reduced to IPv4 (`::ffff:a.b.c.d` becomes `a.b.c.d`);
/// every other address is returned unchanged.
#[must_use]
pub fn canonical(ip: IpAddr) -> IpAddr {
    match ip {
        IpAddr::V6(v6) => v6.to_ipv4_mapped().map_or(ip, IpAddr::V4),
        IpAddr::V4(_) => ip,
    }
}

fn mask4(prefix_len: u8) -> u32 {
    u32::MAX
        .checked_shl(32 - u32::from(prefix_len.min(32)))
        .unwrap_or(0)
}

fn mask6(prefix_len: u8) -> u128 {
    u128::MAX
        .checked_shl(128 - u32::from(prefix_len.min(128)))
        .unwrap_or(0)
}

impl fmt::Display for Cidr {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}/{}", self.addr, self.prefix_len)
    }
}

impl FromStr for Cidr {
    type Err = CidrError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        Self::parse(s)
    }
}

impl<'de> Deserialize<'de> for Cidr {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let text = String::deserialize(deserializer)?;
        Self::parse(&text).map_err(serde::de::Error::custom)
    }
}

#[cfg(test)]
mod tests {
    use std::net::IpAddr;

    use super::{Cidr, canonical};

    fn ip(s: &str) -> IpAddr {
        s.parse().unwrap()
    }

    #[test]
    fn valid_prefixes_round_trip() {
        for text in [
            "0.0.0.0/0",
            "10.0.0.0/8",
            "192.168.1.0/24",
            "192.168.1.7/32",
            "::/0",
            "fd00::/8",
            "fe80::/10",
            "2001:db8::1/128",
        ] {
            let c = Cidr::parse(text).unwrap();
            assert_eq!(c.to_string(), text);
        }
    }

    #[test]
    fn invalid_prefixes_are_refused_with_a_reason() {
        let cases = [
            ("192.168.1.0", "no prefix length"),
            ("192.168.1.0/", "not a prefix length"),
            ("192.168.1.0/ 8", "not a prefix length"),
            ("192.168.1.0/+8", "not a prefix length"),
            ("192.168.1.0/-1", "not a prefix length"),
            ("10.0.0.0/08", "not a prefix length"),
            ("10.0.0.0/00", "not a prefix length"),
            ("192.168.1.0/33", "larger than 32"),
            ("::/129", "larger than 128"),
            ("192.168.1.5/24", "host bits"),
            ("fd00::1/8", "host bits"),
            ("fe80::1%eth0/64", "zone ids"),
            ("::ffff:10.0.0.0/104", "IPv4-mapped"),
            ("::ffff:0:0/96", "IPv4-mapped"),
            ("example.com/24", "not an IP address"),
            ("/24", "not an IP address"),
            ("10.0.0.0/8/8", "not a prefix length"),
            ("", "no prefix length"),
        ];
        for (text, reason) in cases {
            let e = Cidr::parse(text).unwrap_err().to_string();
            assert!(e.contains(reason), "{text:?}: {e}");
        }
    }

    #[test]
    fn host_bits_error_suggests_the_network() {
        let e = Cidr::parse("192.168.1.5/24").unwrap_err().to_string();
        assert!(e.contains("192.168.1.0/24"), "{e}");
    }

    #[test]
    fn contains_respects_the_prefix_and_the_family() {
        let lan = Cidr::parse("192.168.1.0/24").unwrap();
        assert!(lan.contains(ip("192.168.1.0")));
        assert!(lan.contains(ip("192.168.1.255")));
        assert!(!lan.contains(ip("192.168.2.0")));
        assert!(!lan.contains(ip("192.168.0.255")));
        assert!(!lan.contains(ip("::1")));
        let all4 = Cidr::parse("0.0.0.0/0").unwrap();
        assert!(all4.contains(ip("8.8.8.8")));
        assert!(!all4.contains(ip("2001:db8::1")));
        let host = Cidr::parse("2001:db8::1/128").unwrap();
        assert!(host.contains(ip("2001:db8::1")));
        assert!(!host.contains(ip("2001:db8::2")));
        let all6 = Cidr::parse("::/0").unwrap();
        assert!(all6.contains(ip("2001:db8::2")));
    }

    #[test]
    fn mapped_peers_are_ipv4() {
        let lan = Cidr::parse("192.168.1.0/24").unwrap();
        assert!(lan.contains(ip("::ffff:192.168.1.9")));
        assert!(!lan.contains(ip("::ffff:192.168.2.9")));
        // A mapped peer is never matched by an IPv6 rule, not even ::/0.
        assert!(
            !Cidr::parse("::/0")
                .unwrap()
                .contains(ip("::ffff:192.168.1.9"))
        );
        assert_eq!(canonical(ip("::ffff:1.2.3.4")), ip("1.2.3.4"));
        assert_eq!(canonical(ip("::1")), ip("::1"));
        assert_eq!(canonical(ip("1.2.3.4")), ip("1.2.3.4"));
    }
}
