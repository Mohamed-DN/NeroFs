// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Mohamed-DN and NeroFS contributors
// Additional permission under AGPL-3.0 section 7: NeroFS Plugin Exception 1.0 (LICENSE-EXCEPTION.md)

//! Randomness seam (ROADMAP A11, BACKLOG I-35).
//!
//! All NeroFS code draws random bytes through an [`Rng`]. Production code always receives
//! [`OsRng`], the operating system's cryptographically secure source. `SeededRng` (feature
//! `test-util`) replays a fixed stream for deterministic tests; it is **not** cryptographic and
//! cannot be compiled into a production build (`scripts/check-crate-graph.sh`).

use std::fmt;

use crate::error::{Error, ErrorKind, Result};

/// Source of random bytes.
pub trait Rng: Send + fmt::Debug {
    /// Fills `dest` with random bytes.
    ///
    /// # Errors
    ///
    /// [`ErrorKind::Io`] when the underlying source fails.
    fn fill_bytes(&mut self, dest: &mut [u8]) -> Result<()>;

    /// A random `u64`.
    ///
    /// # Errors
    ///
    /// As [`Rng::fill_bytes`].
    fn next_u64(&mut self) -> Result<u64> {
        let mut b = [0u8; 8];
        self.fill_bytes(&mut b)?;
        Ok(u64::from_le_bytes(b))
    }
}

impl<R: Rng + ?Sized> Rng for Box<R> {
    fn fill_bytes(&mut self, dest: &mut [u8]) -> Result<()> {
        (**self).fill_bytes(dest)
    }

    fn next_u64(&mut self) -> Result<u64> {
        (**self).next_u64()
    }
}

/// The operating system's CSPRNG (`getrandom`). The only code in core that reads it.
#[derive(Debug, Clone, Copy, Default)]
pub struct OsRng;

impl Rng for OsRng {
    #[allow(clippy::disallowed_methods, reason = "the randomness seam itself")]
    fn fill_bytes(&mut self, dest: &mut [u8]) -> Result<()> {
        getrandom::fill(dest).map_err(|e| {
            Error::new(ErrorKind::Io, "operating-system random source failed").with_source(e)
        })
    }
}

#[cfg(any(test, feature = "test-util"))]
pub use seeded::SeededRng;

#[cfg(any(test, feature = "test-util"))]
mod seeded {
    use super::Rng;
    use crate::error::Result;

    /// Deterministic SplitMix64 stream (feature `test-util`). **Not cryptographic**: never use it
    /// for keys, MAC secrets or anything an attacker must not predict.
    #[derive(Debug, Clone)]
    pub struct SeededRng {
        state: u64,
    }

    impl SeededRng {
        /// A stream determined entirely by `seed`.
        #[must_use]
        pub const fn new(seed: u64) -> Self {
            Self { state: seed }
        }

        const fn step(&mut self) -> u64 {
            self.state = self.state.wrapping_add(0x9E37_79B9_7F4A_7C15);
            let mut z = self.state;
            z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
            z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
            z ^ (z >> 31)
        }
    }

    impl Rng for SeededRng {
        fn fill_bytes(&mut self, dest: &mut [u8]) -> Result<()> {
            for chunk in dest.chunks_mut(8) {
                let word = self.step().to_le_bytes();
                for (d, s) in chunk.iter_mut().zip(word) {
                    *d = s;
                }
            }
            Ok(())
        }

        fn next_u64(&mut self) -> Result<u64> {
            Ok(self.step())
        }
    }
}

#[cfg(test)]
mod tests {
    use super::{OsRng, Rng, SeededRng};

    #[test]
    fn seeded_rng_matches_the_splitmix64_reference() {
        // First outputs of the reference splitmix64.c (Vigna) for seed 0.
        let mut r = SeededRng::new(0);
        assert_eq!(r.next_u64().unwrap(), 0xE220_A839_7B1D_CDAF);
        assert_eq!(r.next_u64().unwrap(), 0x6E78_9E6A_A1B9_65F4);
    }

    #[test]
    fn same_seed_same_stream() {
        let (mut a, mut b) = (SeededRng::new(42), SeededRng::new(42));
        let (mut x, mut y) = ([0u8; 37], [0u8; 37]);
        a.fill_bytes(&mut x).unwrap();
        b.fill_bytes(&mut y).unwrap();
        assert_eq!(x, y);
        assert_ne!(x, [0u8; 37]);
        assert_eq!(a.next_u64().unwrap(), b.next_u64().unwrap());
    }

    #[test]
    fn fill_bytes_matches_next_u64_little_endian() {
        let mut a = SeededRng::new(9);
        let mut b = SeededRng::new(9);
        let mut buf = [0u8; 8];
        a.fill_bytes(&mut buf).unwrap();
        assert_eq!(u64::from_le_bytes(buf), b.next_u64().unwrap());
    }

    #[test]
    fn boxed_rng_delegates() {
        let mut boxed: Box<dyn Rng> = Box::new(SeededRng::new(0));
        assert_eq!(boxed.next_u64().unwrap(), 0xE220_A839_7B1D_CDAF);
    }

    #[test]
    fn os_rng_fills_bytes() {
        let mut r = OsRng;
        let (mut x, mut y) = ([0u8; 32], [0u8; 32]);
        r.fill_bytes(&mut x).unwrap();
        r.fill_bytes(&mut y).unwrap();
        // 2^-256 chance of a false failure.
        assert_ne!(x, y);
        r.fill_bytes(&mut []).unwrap();
    }
}
