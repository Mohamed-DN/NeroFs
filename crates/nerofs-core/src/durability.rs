// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Mohamed-DN and NeroFS contributors
// Additional permission under AGPL-3.0 section 7: NeroFS Plugin Exception 1.0 (LICENSE-EXCEPTION.md)

//! Durability classes (`ARCHITECTURE.md` §4.2): the promise a successful reply makes.
//!
//! | Class | Meaning |
//! |---|---|
//! | `volatile` | in server memory or page cache only |
//! | `local-durable` | journal record fsynced on local media |
//! | `replicated-durable` | local-durable and on N ≥ 2 independent devices or nodes |
//! | `remote-durable` | local-durable and stored in the remote object tier |
//!
//! [`Durability::satisfies`] answers "does a reply with this class meet that requirement?".
//! It is a partial order: `replicated-durable` and `remote-durable` each imply `local-durable`,
//! but neither implies the other, so the type deliberately has no `Ord`.

use std::fmt;
use std::str::FromStr;

use crate::error::{Error, ErrorKind, Result};

/// The durability class of an acknowledged operation.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum Durability {
    /// In server memory or page cache only.
    Volatile,
    /// Journal record fsynced on local media.
    LocalDurable,
    /// Local-durable and on N ≥ 2 independent devices or nodes (Phase 6).
    ReplicatedDurable,
    /// Local-durable and stored in the remote object tier.
    RemoteDurable,
}

impl Durability {
    /// Every class, weakest first.
    pub const ALL: [Self; 4] = [
        Self::Volatile,
        Self::LocalDurable,
        Self::ReplicatedDurable,
        Self::RemoteDurable,
    ];

    /// The stable name used in config, logs and the API.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Volatile => "volatile",
            Self::LocalDurable => "local-durable",
            Self::ReplicatedDurable => "replicated-durable",
            Self::RemoteDurable => "remote-durable",
        }
    }

    /// Whether an operation acknowledged with `self` meets a `required` class.
    #[must_use]
    pub const fn satisfies(self, required: Self) -> bool {
        matches!(
            (self, required),
            (_, Self::Volatile)
                | (
                    Self::LocalDurable | Self::ReplicatedDurable | Self::RemoteDurable,
                    Self::LocalDurable,
                )
                | (Self::ReplicatedDurable, Self::ReplicatedDurable)
                | (Self::RemoteDurable, Self::RemoteDurable)
        )
    }

    /// Whether the data survives a server crash.
    #[must_use]
    pub const fn survives_crash(self) -> bool {
        !matches!(self, Self::Volatile)
    }
}

impl fmt::Display for Durability {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl FromStr for Durability {
    type Err = Error;

    fn from_str(s: &str) -> Result<Self> {
        Self::ALL
            .into_iter()
            .find(|d| d.as_str() == s)
            .ok_or_else(|| {
                Error::new(
                    ErrorKind::InvalidArgument,
                    format!(
                        "unknown durability class {s:?}; expected one of volatile, local-durable, replicated-durable, remote-durable"
                    ),
                )
            })
    }
}

#[cfg(test)]
mod tests {
    use super::Durability::{self, LocalDurable, RemoteDurable, ReplicatedDurable, Volatile};

    #[test]
    fn names_round_trip() {
        for d in Durability::ALL {
            assert_eq!(d.to_string().parse::<Durability>().unwrap(), d);
        }
        assert_eq!(LocalDurable.as_str(), "local-durable");
        assert!("Local-Durable".parse::<Durability>().is_err());
        assert!("".parse::<Durability>().is_err());
    }

    #[test]
    fn serde_names_match_display() {
        #[derive(Debug, PartialEq, serde::Serialize, serde::Deserialize)]
        struct W {
            d: Durability,
        }
        for d in Durability::ALL {
            let text = format!("d = \"{d}\"\n");
            assert_eq!(toml::to_string(&W { d }).unwrap(), text);
            let w: W = toml::from_str(&text).unwrap();
            assert_eq!(w.d, d);
        }
        assert!(toml::from_str::<W>("d = \"local_durable\"\n").is_err());
    }

    #[test]
    fn satisfies_matches_the_documented_partial_order() {
        // rows: acknowledged class; columns: required class in Durability::ALL order
        let table = [
            (Volatile, [true, false, false, false]),
            (LocalDurable, [true, true, false, false]),
            (ReplicatedDurable, [true, true, true, false]),
            (RemoteDurable, [true, true, false, true]),
        ];
        for (acked, row) in table {
            for (required, expected) in Durability::ALL.into_iter().zip(row) {
                assert_eq!(acked.satisfies(required), expected, "{acked} vs {required}");
            }
        }
    }

    #[test]
    fn only_volatile_is_lost_on_crash() {
        assert!(!Volatile.survives_crash());
        assert!(LocalDurable.survives_crash());
        assert!(ReplicatedDurable.survives_crash());
        assert!(RemoteDurable.survives_crash());
    }
}
