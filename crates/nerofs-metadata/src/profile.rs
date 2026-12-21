// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Mohamed-DN and NeroFS contributors
// Additional permission under AGPL-3.0 section 7: NeroFS Plugin Exception 1.0 (LICENSE-EXCEPTION.md)

//! Semantic profiles (`ADR-0006`, `WP-2.4b`), pinned Unicode 18.0 NFD + simple case folding
//! (`ADR-0015`, `Q2-18`), UTF-16 name validation (`PC-10`), and Windows/SMB name predicates &
//! reversible private-use mapping (`PC-16`).

use icu_casemap::CaseMapper;
use icu_normalizer::DecomposingNormalizer;
use nerofs_core::error::{Error, ErrorKind, Result};

use crate::schema::{MAX_NAME, Reader, corrupt};

/// Pinned Unicode standard version for casefold index `C` (`ADR-0015`): Unicode 18.0.
pub const UNICODE_CASEFOLD_VERSION: u16 = 1800;
/// Metadata key prefix storing the dataset's [`ProfileRecord`] (`G`).
pub const PREFIX_PROFILE: u8 = b'G';
/// Encoded length of a [`ProfileRecord`] v1: `ver(1) | profile(1) | unicode(2) | reserved(4)`.
pub const PROFILE_RECORD_LEN: usize = 8;
const PROFILE_RECORD_VERSION: u8 = 1;

/// Returns the metadata key `G` storing [`ProfileRecord`].
#[must_use]
pub fn profile_key() -> Vec<u8> {
    vec![PREFIX_PROFILE]
}

/// Dataset semantic profile (`ADR-0006`, `Q2-17`).
///
/// `object` is deferred to Phase 5 with S3 (`Q2-17`).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash)]
#[repr(u8)]
pub enum SemanticProfile {
    /// Byte-exact case-sensitive POSIX semantics (default).
    #[default]
    Posix = 1,
    /// Case-insensitive, case-preserving Windows/SMB semantics; rejects Windows-illegal names.
    Windows = 2,
    /// Case-insensitive, case-preserving mixed semantics; allows Windows-illegal names (hidden
    /// from SMB via [`is_smb_representable`], `PC-16`).
    Mixed = 3,
}

impl SemanticProfile {
    /// Stored byte representation (`1..=3`).
    #[must_use]
    pub const fn as_u8(self) -> u8 {
        self as u8
    }

    /// Decodes a stored semantic profile byte.
    ///
    /// # Errors
    ///
    /// [`ErrorKind::Corrupt`] for unknown values.
    pub fn from_u8(raw: u8) -> Result<Self> {
        match raw {
            1 => Ok(Self::Posix),
            2 => Ok(Self::Windows),
            3 => Ok(Self::Mixed),
            _ => Err(corrupt("unknown semantic profile")),
        }
    }

    /// Whether this profile maintains and uses the Unicode casefold/NFD index `C` (`PC-11`).
    #[must_use]
    pub const fn uses_casefold(self) -> bool {
        matches!(self, Self::Windows | Self::Mixed)
    }

    /// Whether this profile refuses Windows-illegal names on creation/rename (`PC-16`).
    #[must_use]
    pub const fn rejects_windows_illegal(self) -> bool {
        matches!(self, Self::Windows)
    }
}

/// Value stored under metadata key `G` (8 bytes big-endian).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct ProfileRecord {
    /// Active dataset semantic profile.
    pub profile: SemanticProfile,
    /// Pinned Unicode version (`UNICODE_CASEFOLD_VERSION`).
    pub unicode_version: u16,
}

impl Default for ProfileRecord {
    fn default() -> Self {
        Self {
            profile: SemanticProfile::Posix,
            unicode_version: UNICODE_CASEFOLD_VERSION,
        }
    }
}

impl ProfileRecord {
    /// Encodes the record into exactly 8 big-endian bytes.
    #[must_use]
    pub fn encode(self) -> [u8; PROFILE_RECORD_LEN] {
        let mut out = [0u8; PROFILE_RECORD_LEN];
        out[0] = PROFILE_RECORD_VERSION;
        out[1] = self.profile.as_u8();
        out[2..4].copy_from_slice(&self.unicode_version.to_be_bytes());
        out
    }

    /// Strictly decodes an 8-byte profile record.
    ///
    /// # Errors
    ///
    /// [`ErrorKind::UnsupportedFormat`] for unknown version; [`ErrorKind::Corrupt`] for wrong
    /// length, unknown profile tag, or non-zero reserved bytes.
    pub fn decode(bytes: &[u8]) -> Result<Self> {
        let mut r = Reader::new(bytes, "profile record must be 8 bytes");
        let ver = r.u8()?;
        if ver != PROFILE_RECORD_VERSION {
            return Err(Error::new(
                ErrorKind::UnsupportedFormat,
                format!("unsupported profile record version {ver}"),
            ));
        }
        let profile = SemanticProfile::from_u8(r.u8()?)?;
        let unicode_version = r.u16()?;
        let reserved = r.take::<4>()?;
        if reserved != [0u8; 4] {
            return Err(corrupt("profile record reserved bytes are not zero"));
        }
        r.finish()?;
        Ok(Self {
            profile,
            unicode_version,
        })
    }
}

/// Computes the canonical casefold/NFD collision key (`ADR-0015`, `PC-11`, `PC-12`):
/// `NFD(simple_fold(NFD(name)))` under pinned Unicode 18.0.
///
/// Strictly idempotent: `fold_name_key(from_utf8(&fold_name_key(s))) == fold_name_key(s)`.
#[must_use]
pub fn fold_name_key(name: &str) -> Vec<u8> {
    let nfd = DecomposingNormalizer::new_nfd();
    let cm = CaseMapper::new();
    let folded_iter = nfd.normalize_iter(name.chars()).map(|c| cm.simple_fold(c));
    let mut out = String::with_capacity(name.len());
    for c in nfd.normalize_iter(folded_iter) {
        out.push(c);
    }
    out.into_bytes()
}

/// Validates UTF-8 and computes [`fold_name_key`] (`PC-10`, `PC-11`).
///
/// # Errors
///
/// [`ErrorKind::InvalidArgument`] if `name` is not valid UTF-8.
pub fn fold_name_bytes(name: &[u8]) -> Result<Vec<u8>> {
    let s = std::str::from_utf8(name).map_err(|_| {
        Error::new(
            ErrorKind::InvalidArgument,
            "name is not valid UTF-8 (PC-10)",
        )
    })?;
    Ok(fold_name_key(s))
}

/// Validates and converts a UTF-16 component name (e.g. from SMB) into UTF-8 (`PC-10`, `PC-3`).
///
/// Rejects empty names, unpaired surrogates, NUL, `'/'`, `.`/`..`, and UTF-8 length > 255 bytes.
///
/// # Errors
///
/// [`ErrorKind::InvalidArgument`] or [`ErrorKind::NameTooLong`].
pub fn validate_utf16_name(units: &[u16]) -> Result<Vec<u8>> {
    if units.is_empty() {
        return Err(Error::new(
            ErrorKind::InvalidArgument,
            "entry name is empty",
        ));
    }
    let mut s = String::with_capacity(units.len());
    for decoded in char::decode_utf16(units.iter().copied()) {
        let ch = decoded.map_err(|_| {
            Error::new(
                ErrorKind::InvalidArgument,
                "entry name contains an unpaired UTF-16 surrogate (PC-10)",
            )
        })?;
        if ch == '\0' || ch == '/' {
            return Err(Error::new(
                ErrorKind::InvalidArgument,
                "entry name contains NUL or '/'",
            ));
        }
        s.push(ch);
    }
    if s == "." || s == ".." {
        return Err(Error::new(
            ErrorKind::InvalidArgument,
            "'.' and '..' are not valid entry names",
        ));
    }
    if s.len() > MAX_NAME {
        return Err(Error::new(
            ErrorKind::NameTooLong,
            "entry name is longer than 255 UTF-8 bytes (PC-3)",
        ));
    }
    Ok(s.into_bytes())
}

/// Why a name cannot be represented directly on Windows/SMB (`PC-16`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum SmbNameReason {
    /// Not valid UTF-8 (`PC-10`).
    NonUtf8,
    /// Contains an ASCII control character (`0x00..=0x1F`).
    ControlChar,
    /// Contains one of `\ : * ? " < > |`.
    IllegalChar(char),
    /// Ends with `' '` or `'.'`.
    TrailingSpaceOrDot,
    /// Matches a Windows reserved device name (`CON`, `PRN`, `AUX`, `NUL`, `CONIN$`, `CONOUT$`,
    /// `COM1..9`, `LPT1..9`, and superscript `¹`/`²`/`³` variants).
    ReservedDeviceName,
}

/// Result of checking whether a name is directly representable on Windows/SMB (`PC-16`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum SmbNameCheck {
    /// Safe to expose directly to SMB/Windows clients.
    Representable,
    /// Must be hidden or mapped via private-use area on SMB.
    Unrepresentable(SmbNameReason),
}

impl SmbNameCheck {
    /// Whether the name is directly representable.
    #[must_use]
    pub const fn is_representable(self) -> bool {
        matches!(self, Self::Representable)
    }
}

const WINDOWS_ILLEGAL_CHARS: [char; 8] = ['\\', ':', '*', '?', '"', '<', '>', '|'];

fn is_windows_reserved_device(name: &str) -> bool {
    let stem = name.split('.').next().unwrap_or(name).trim_end_matches(' ');
    let upper = stem.to_ascii_uppercase();
    if matches!(
        upper.as_str(),
        "CON" | "PRN" | "AUX" | "NUL" | "CONIN$" | "CONOUT$"
    ) {
        return true;
    }
    if upper.starts_with("COM") || upper.starts_with("LPT") {
        let mut chars = upper[3..].chars();
        if let (Some(ch), None) = (chars.next(), chars.next()) {
            return matches!(ch, '1'..='9' | '\u{00B9}' | '\u{00B2}' | '\u{00B3}');
        }
    }
    false
}

/// Evaluates whether a non-empty entry `name` is directly representable on Windows/SMB (`PC-16`).
///
/// Callers must enforce non-emptiness separately (e.g. via `validate_name`); an empty slice passes
/// all character checks and returns [`SmbNameCheck::Representable`].
#[must_use]
pub fn is_smb_representable(name: &[u8]) -> SmbNameCheck {
    let Ok(s) = std::str::from_utf8(name) else {
        return SmbNameCheck::Unrepresentable(SmbNameReason::NonUtf8);
    };
    for ch in s.chars() {
        if (ch as u32) <= 0x1F {
            return SmbNameCheck::Unrepresentable(SmbNameReason::ControlChar);
        }
        if WINDOWS_ILLEGAL_CHARS.contains(&ch) {
            return SmbNameCheck::Unrepresentable(SmbNameReason::IllegalChar(ch));
        }
    }
    if s.ends_with(' ') || s.ends_with('.') {
        return SmbNameCheck::Unrepresentable(SmbNameReason::TrailingSpaceOrDot);
    }
    if is_windows_reserved_device(s) {
        return SmbNameCheck::Unrepresentable(SmbNameReason::ReservedDeviceName);
    }
    SmbNameCheck::Representable
}

/// Reversibly maps the 8 Windows-illegal ASCII punctuation characters (`\ : * ? " < > |`) into
/// Unicode Private Use Area `U+F000 + code` (e.g. `:` -> `U+F03A`, `PC-16`).
///
/// Note: round-tripping assumes inputs do not already contain literal `U+F0xx` code points
/// matching those 8 mapped values (e.g. `U+F03A`); control chars, trailing spaces/dots, and
/// reserved device names are outside this mapping's scope.
#[must_use]
pub fn smb_map_private_use(name: &str) -> String {
    let mut out = String::with_capacity(name.len());
    for ch in name.chars() {
        if WINDOWS_ILLEGAL_CHARS.contains(&ch)
            && let Some(mapped) = char::from_u32(0xF000 + ch as u32)
        {
            out.push(mapped);
        } else {
            out.push(ch);
        }
    }
    out
}

/// Reverses [`smb_map_private_use`] for the 8 mapped `U+F0xx` code points (`PC-16`).
///
/// Any pre-existing literal `U+F0xx` code point colliding with one of the 8 mapped illegal
/// punctuation characters is decoded back to its ASCII counterpart.
#[must_use]
pub fn smb_unmap_private_use(name: &str) -> String {
    let mut out = String::with_capacity(name.len());
    for ch in name.chars() {
        let code = ch as u32;
        if (0xF000..=0xF07F).contains(&code)
            && let Some(orig) = char::from_u32(code - 0xF000)
            && WINDOWS_ILLEGAL_CHARS.contains(&orig)
        {
            out.push(orig);
        } else {
            out.push(ch);
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn profile_record_golden_and_corrupt() {
        let rec = ProfileRecord {
            profile: SemanticProfile::Windows,
            unicode_version: UNICODE_CASEFOLD_VERSION,
        };
        let enc = rec.encode();
        assert_eq!(enc, [1, 2, 0x07, 0x08, 0, 0, 0, 0]);
        assert_eq!(ProfileRecord::decode(&enc).unwrap(), rec);

        let mut bad_ver = enc;
        bad_ver[0] = 2;
        assert_eq!(
            ProfileRecord::decode(&bad_ver).unwrap_err().kind(),
            ErrorKind::UnsupportedFormat
        );

        let mut bad_prof = enc;
        bad_prof[1] = 9;
        assert_eq!(
            ProfileRecord::decode(&bad_prof).unwrap_err().kind(),
            ErrorKind::Corrupt
        );

        let mut bad_res = enc;
        bad_res[7] = 1;
        assert_eq!(
            ProfileRecord::decode(&bad_res).unwrap_err().kind(),
            ErrorKind::Corrupt
        );
        assert_eq!(
            ProfileRecord::decode(&enc[..7]).unwrap_err().kind(),
            ErrorKind::Corrupt
        );
    }

    #[test]
    fn casefold_nfc_nfd_and_unicode_folding() {
        // ASCII case folding.
        assert_eq!(fold_name_key("Hello.TXT"), fold_name_key("hello.txt"));
        // NFC vs NFD equivalence (PC-12).
        assert_eq!(fold_name_key("caf\u{00E9}"), fold_name_key("cafe\u{0301}"));
        assert_eq!(fold_name_key("CAF\u{00C9}"), fold_name_key("cafe\u{0301}"));
        // Greek final sigma & capital sigma (simple fold C+S).
        assert_eq!(fold_name_key("\u{03A3}"), fold_name_key("\u{03C3}"));
        assert_eq!(fold_name_key("\u{03A3}"), fold_name_key("\u{03C2}"));
        // Turkish capital dotted I and dotless i.
        assert_ne!(fold_name_key("i"), fold_name_key("\u{0131}"));
        assert_eq!(fold_name_key("I"), fold_name_key("i"));
        // Simple fold does NOT expand 'ß' to "ss" (C+S 1-to-1 mapping).
        assert_ne!(fold_name_key("\u{00DF}"), fold_name_key("ss"));
        // Idempotence.
        for s in [
            "Hello",
            "caf\u{00E9}",
            "cafe\u{0301}",
            "\u{03A3}\u{03C2}",
            "\u{0130}stanbul",
            "\u{212A}elvin",
        ] {
            let f1 = fold_name_key(s);
            let f1_str = std::str::from_utf8(&f1).unwrap();
            let f2 = fold_name_key(f1_str);
            assert_eq!(f1, f2, "not idempotent for {s:?}");
        }
    }

    #[test]
    fn utf16_validation_and_smb_predicates() {
        assert_eq!(
            validate_utf16_name(&[b'o' as u16, b'k' as u16]).unwrap(),
            b"ok"
        );
        // Unpaired high surrogate.
        assert_eq!(
            validate_utf16_name(&[0xD800]).unwrap_err().kind(),
            ErrorKind::InvalidArgument
        );
        // Unpaired low surrogate.
        assert_eq!(
            validate_utf16_name(&[0xDC00]).unwrap_err().kind(),
            ErrorKind::InvalidArgument
        );
        // Valid surrogate pair (U+1F600).
        assert_eq!(
            validate_utf16_name(&[0xD83D, 0xDE00]).unwrap(),
            "\u{1F600}".as_bytes()
        );
        // Illegal chars & reserved names.
        assert_eq!(
            is_smb_representable(b"normal.txt"),
            SmbNameCheck::Representable
        );
        assert_eq!(
            is_smb_representable(&[0xFF]),
            SmbNameCheck::Unrepresentable(SmbNameReason::NonUtf8)
        );
        assert_eq!(
            is_smb_representable(b"a:b"),
            SmbNameCheck::Unrepresentable(SmbNameReason::IllegalChar(':'))
        );
        assert_eq!(
            is_smb_representable(b"a\x01b"),
            SmbNameCheck::Unrepresentable(SmbNameReason::ControlChar)
        );
        assert_eq!(
            is_smb_representable(b"trail "),
            SmbNameCheck::Unrepresentable(SmbNameReason::TrailingSpaceOrDot)
        );
        assert_eq!(
            is_smb_representable(b"trail."),
            SmbNameCheck::Unrepresentable(SmbNameReason::TrailingSpaceOrDot)
        );
        assert_eq!(
            is_smb_representable(b"nul.txt"),
            SmbNameCheck::Unrepresentable(SmbNameReason::ReservedDeviceName)
        );
        assert_eq!(
            is_smb_representable(b"COM9"),
            SmbNameCheck::Unrepresentable(SmbNameReason::ReservedDeviceName)
        );
        assert_eq!(is_smb_representable(b"COM0"), SmbNameCheck::Representable);

        // Private-use mapping round-trip.
        let orig = r#"a\b:c*d?e"f<g>h|i"#;
        let mapped = smb_map_private_use(orig);
        assert_eq!(
            is_smb_representable(mapped.as_bytes()),
            SmbNameCheck::Representable
        );
        assert_eq!(smb_unmap_private_use(&mapped), orig);
    }
}
