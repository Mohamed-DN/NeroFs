// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Mohamed-DN and NeroFS contributors
// Additional permission under AGPL-3.0 section 7: NeroFS Plugin Exception 1.0 (LICENSE-EXCEPTION.md)

//! Names and paths of files as text. A name can hold any byte, so every byte except letters without
//! accents, digits and `-._~` travels as `%XX`. The same text works in an address and in JSON.

use std::fmt;

/// Longest path that is taken, in bytes of names.
pub const MAX_PATH: usize = 4096;

/// Text that is no path.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BadPath(&'static str);

impl fmt::Display for BadPath {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.0)
    }
}

impl std::error::Error for BadPath {}

/// One name.
#[must_use]
pub fn encode_name(name: &[u8]) -> String {
    let mut out = String::with_capacity(name.len());
    for &b in name {
        if b.is_ascii_alphanumeric() || b"-._~".contains(&b) {
            out.push(char::from(b));
        } else {
            out.push('%');
            for digit in [b >> 4, b & 15] {
                out.push(char::from(b"0123456789ABCDEF"[usize::from(digit)]));
            }
        }
    }
    out
}

/// The names on the way from the root, as `/a/b`; `/` for the root.
#[must_use]
pub fn encode(names: &[Vec<u8>]) -> String {
    if names.is_empty() {
        return "/".to_owned();
    }
    names
        .iter()
        .flat_map(|n| ["/".to_owned(), encode_name(n)])
        .collect()
}

/// The names in `text`, with or without a slash at the start. Bytes other than `%` may stand for
/// themselves.
///
/// # Errors
///
/// [`BadPath`] for a `%` without two digits, for `.` and `..`, which lead somewhere else than they say, for a
/// zero byte and for more than [`MAX_PATH`] bytes.
pub fn decode(text: &str) -> Result<Vec<Vec<u8>>, BadPath> {
    let names = text.split('/').filter(|part| !part.is_empty());
    let names: Vec<Vec<u8>> = names.map(decode_name).collect::<Result<_, _>>()?;
    if names.iter().map(|n| n.len() + 1).sum::<usize>() > MAX_PATH {
        return Err(BadPath("the path is too long"));
    }
    Ok(names)
}

/// The reverse of [`encode_name`].
///
/// # Errors
///
/// As [`decode`]; also for a `/`.
pub fn decode_name(text: &str) -> Result<Vec<u8>, BadPath> {
    let mut out = Vec::with_capacity(text.len());
    let mut bytes = text.bytes();
    while let Some(b) = bytes.next() {
        if b != b'%' {
            out.push(b);
            continue;
        }
        let mut digit = || {
            bytes
                .next()
                .and_then(|b| char::from(b).to_digit(16))
                .and_then(|d| u8::try_from(d).ok())
                .ok_or(BadPath("a path has two hexadecimal digits after each %"))
        };
        out.push(digit()? << 4 | digit()?);
    }
    if matches!(&out[..], b"." | b"..") {
        return Err(BadPath("write the path without . and .."));
    }
    if out.contains(&0) || out.contains(&b'/') {
        return Err(BadPath("a name cannot hold a zero byte or a slash"));
    }
    Ok(out)
}

#[cfg(test)]
#[allow(clippy::unwrap_used, reason = "a failure is a failed test")]
mod tests {
    use super::*;

    #[test]
    fn every_name_survives() {
        let all: Vec<u8> = (1..=255).filter(|b| *b != b'/').collect();
        let names = [
            b"a b".to_vec(),
            "così 100%.txt".into(),
            all,
            b"...".to_vec(),
        ];
        let text = encode(&names);
        assert!(
            text.bytes()
                .all(|b| b.is_ascii_graphic() && !b"?#&=+\"\\".contains(&b))
        );
        assert_eq!(decode(&text).unwrap(), names);
        assert_eq!(encode(&[]), "/");
        for root in ["", "/", "//"] {
            assert!(decode(root).unwrap().is_empty());
        }
        assert_eq!(
            decode("così/b/").unwrap(),
            [b"cos\xc3\xac".to_vec(), b"b".to_vec()]
        );
    }

    #[test]
    fn what_is_no_path_is_refused() {
        for bad in [
            "a/../b", ".", "%2e%2E", "%", "%4", "%zz", "%+1", "a%00", "a%2fb", "%é",
        ] {
            assert!(decode(bad).is_err(), "{bad}");
        }
        assert!(decode(&"a/".repeat(MAX_PATH / 2)).is_ok());
        assert!(decode(&"a/".repeat(MAX_PATH / 2 + 1)).is_err());
    }
}
