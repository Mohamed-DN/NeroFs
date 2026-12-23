// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Mohamed-DN and NeroFS contributors
// Additional permission under AGPL-3.0 section 7: NeroFS Plugin Exception 1.0 (LICENSE-EXCEPTION.md)

//! Secrets: random codes, passwords and the six digits of an authenticator app.

use argon2::password_hash::{PasswordHasher, PasswordVerifier};
use argon2::{Algorithm, Argon2, Params, Version};
use aws_lc_rs::{constant_time, digest, hmac, rand};

/// Shortest password.
pub const MIN_PASSWORD: usize = 12;
/// Longest password, in bytes; a longer one would only cost work.
pub const MAX_PASSWORD: usize = 256;
/// Seconds that a code of the app is valid.
const STEP: i64 = 30;
/// Letters that nobody confuses: base32 of Crockford in lower case, 32 of them.
const LETTERS: &[u8; 32] = b"0123456789abcdefghjkmnpqrstvwxyz";
const BASE32: &[u8; 32] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";

/// The system gave no random numbers, or a hash could not be made.
#[derive(Debug)]
pub struct Failed;

/// Random bytes from the system.
///
/// # Errors
///
/// If it has none.
pub fn random<const N: usize>() -> Result<[u8; N], Failed> {
    let mut bytes = [0; N];
    rand::fill(&mut bytes).map_err(|_| Failed)?;
    Ok(bytes)
}

fn letters(bytes: &[u8], alphabet: &[u8; 32]) -> String {
    let (mut out, mut buffer, mut bits) = (String::new(), 0_u32, 0);
    for b in bytes {
        buffer = (buffer << 8) | u32::from(*b);
        bits += 8;
        while bits >= 5 {
            bits -= 5;
            let i = (buffer >> bits) & 31;
            out.extend(
                usize::try_from(i)
                    .ok()
                    .and_then(|i| alphabet.get(i))
                    .map(|b| char::from(*b)),
            );
        }
    }
    if bits > 0 {
        let i = (buffer << (5 - bits)) & 31;
        out.extend(
            usize::try_from(i)
                .ok()
                .and_then(|i| alphabet.get(i))
                .map(|b| char::from(*b)),
        );
    }
    out
}

/// A code of 100 random bits for an invitation: four groups of five letters.
///
/// # Errors
///
/// As [`random`].
pub fn invitation_code() -> Result<String, Failed> {
    let all = letters(&random::<13>()?, LETTERS);
    let groups: Vec<&str> = (0..4).filter_map(|i| all.get(i * 5..i * 5 + 5)).collect();
    Ok(groups.join("-"))
}

/// What somebody typed as a code, in the form in which it was made: no spaces or lines, lower case, and the
/// letters that look like digits as digits.
#[must_use]
pub fn tidy_code(typed: &str) -> String {
    let same = |c: char| match c.to_ascii_lowercase() {
        'o' => '0',
        'i' | 'l' => '1',
        c => c,
    };
    let bare: Vec<char> = typed
        .chars()
        .filter(char::is_ascii_alphanumeric)
        .map(same)
        .collect();
    bare.chunks(5)
        .map(|g| g.iter().collect::<String>())
        .collect::<Vec<_>>()
        .join("-")
}

/// A token of 256 random bits for a cookie.
///
/// # Errors
///
/// As [`random`].
pub fn token() -> Result<String, Failed> {
    Ok(letters(&random::<32>()?, LETTERS))
}

/// SHA-256 in hexadecimal, for tokens that are random already.
#[must_use]
pub fn fingerprint(bytes: &[u8]) -> String {
    let d = digest::digest(&digest::SHA256, bytes);
    d.as_ref().iter().map(|b| format!("{b:02x}")).collect()
}

fn argon() -> Result<Argon2<'static>, Failed> {
    // 64 MiB, three passes (RFC 9106 names this for machines with little memory).
    let params = Params::new(64 * 1024, 3, 1, None).map_err(|_| Failed)?;
    Ok(Argon2::new(Algorithm::Argon2id, Version::V0x13, params))
}

/// The stored form of a password. Slow on purpose.
///
/// # Errors
///
/// As [`random`].
pub fn hash_password(password: &str) -> Result<String, Failed> {
    let salt = random::<16>()?;
    let hash: argon2::password_hash::phc::PasswordHash = argon()?
        .hash_password_with_salt(password.as_bytes(), &salt)
        .map_err(|_| Failed)?;
    Ok(hash.to_string())
}

/// Whether `password` belongs to `stored`. Takes as long for a wrong one as for the right one.
#[must_use]
pub fn password_fits(password: &str, stored: &str) -> bool {
    argon().is_ok_and(|a| a.verify_password(password.as_bytes(), stored).is_ok())
}

/// The secret that the app and this page share.
#[derive(Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct AppSecret([u8; 20]);

impl std::fmt::Debug for AppSecret {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("AppSecret(..)")
    }
}

impl AppSecret {
    /// A new one.
    ///
    /// # Errors
    ///
    /// As [`random`].
    pub fn new() -> Result<Self, Failed> {
        random().map(Self)
    }

    /// For somebody who types it into the app.
    #[must_use]
    pub fn text(&self) -> String {
        letters(&self.0, BASE32)
    }

    /// What the QR code says.
    #[must_use]
    pub fn uri(&self, server: &str, name: &str) -> String {
        let plain = |s: &str| -> String {
            s.bytes()
                .map(|b| {
                    if b.is_ascii_alphanumeric() || b"-._".contains(&b) {
                        char::from(b).to_string()
                    } else {
                        format!("%{b:02X}")
                    }
                })
                .collect()
        };
        let (server, name) = (plain(server), plain(name));
        format!(
            "otpauth://totp/NeroFS%20{server}:{name}?secret={}&issuer=NeroFS%20{server}",
            self.text()
        )
    }

    /// The six digits for one step of time (RFC 6238 with SHA-1, which is what the apps have).
    pub(crate) fn digits(&self, step: i64) -> String {
        let key = hmac::Key::new(hmac::HMAC_SHA1_FOR_LEGACY_USE_ONLY, &self.0);
        let tag = hmac::sign(&key, &step.to_be_bytes());
        let mac = tag.as_ref();
        let at = mac.last().map_or(0, |b| usize::from(b & 15));
        let four = mac
            .get(at..at + 4)
            .and_then(|s| <[u8; 4]>::try_from(s).ok())
            .unwrap_or_default();
        format!(
            "{:06}",
            (u32::from_be_bytes(four) & 0x7fff_ffff) % 1_000_000
        )
    }

    /// The step to which `code` belongs, if it is right now and later than `used`: a code counts once.
    /// The clock of the phone may be off by one step.
    #[must_use]
    pub fn accepts(&self, code: &str, now: i64, used: i64) -> Option<i64> {
        let code: String = code.chars().filter(|c| !c.is_whitespace()).collect();
        let step = now.div_euclid(STEP);
        let mut found = None;
        for s in [step - 1, step, step + 1] {
            let same =
                constant_time::verify_slices_are_equal(self.digits(s).as_bytes(), code.as_bytes())
                    .is_ok();
            if same && s > used {
                found = Some(s);
            }
        }
        found
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// RFC 6238, appendix B, with six digits.
    #[test]
    fn the_codes_are_those_of_the_standard() {
        let s = AppSecret(*b"12345678901234567890");
        for (now, code) in [
            (59, "287082"),
            (1_111_111_109, "081804"),
            (1_234_567_890, "005924"),
            (20_000_000_000, "353130"),
        ] {
            assert_eq!(s.digits(now / STEP), code);
            assert_eq!(s.accepts(code, now, 0), Some(now / STEP));
        }
        assert_eq!(s.text(), "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ");
        assert_eq!(
            s.uri("nero casa", "a&b"),
            "otpauth://totp/NeroFS%20nero%20casa:a%26b?secret=GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ&issuer=NeroFS%20nero%20casa"
        );
    }

    #[test]
    fn a_code_of_the_app_counts_once_and_not_for_long() {
        let s = AppSecret(*b"12345678901234567890");
        let now = 59;
        let used = s.accepts("287 082", now, 0).unwrap();
        assert_eq!(s.accepts("287082", now, used), None);
        assert_eq!(s.accepts("287082", now + STEP, 0), Some(1));
        assert_eq!(s.accepts("287082", now + 2 * STEP, 0), None);
        for bad in ["", "28708", "2870820", "287083"] {
            assert_eq!(s.accepts(bad, now, 0), None);
        }
    }

    #[test]
    fn passwords_are_stored_slowly_and_differently_each_time() {
        let (a, b) = (
            hash_password("correct horse").unwrap(),
            hash_password("correct horse").unwrap(),
        );
        assert!(a.starts_with("$argon2id$v=19$m=65536,t=3,p=1$"), "{a}");
        assert_ne!(a, b);
        assert!(password_fits("correct horse", &a) && !password_fits("Correct horse", &a));
        assert!(!password_fits("", "nonsense"));
    }

    #[test]
    fn an_invitation_survives_being_typed() {
        let code = invitation_code().unwrap();
        assert_eq!(code.len(), 23);
        assert_eq!(tidy_code(&code), code);
        assert_eq!(
            tidy_code(&format!(
                " {} ",
                code.to_uppercase()
                    .replace('-', " ")
                    .replace('0', "O")
                    .replace('1', "l")
            )),
            code
        );
        assert_ne!(invitation_code().unwrap(), code);
        assert_eq!(token().unwrap().len(), 52);
    }
}
