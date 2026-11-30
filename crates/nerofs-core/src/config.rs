// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Mohamed-DN and NeroFS contributors
// Additional permission under AGPL-3.0 section 7: NeroFS Plugin Exception 1.0 (LICENSE-EXCEPTION.md)

//! Decoder for `nerofs.toml` (`docs/CONFIGURATION.md`, `DEPLOYMENT_ARCHITECTURE.md` §2.2).
//!
//! Rules:
//! - The Rust types below are the schema. Every table rejects unknown keys, so a misspelt key is an
//!   error, never a silently ignored setting (DittoFS kept inert keys; WP-1.1 ruling 3).
//! - `config_version` is required at the top level. A syntactically valid file written for a
//!   newer schema is refused with an upgrade message before any schema check (unknown keys,
//!   values), so new keys in it are not reported as typos.
//! - Input is bounded ([`MAX_CONFIG_BYTES`]) and must be UTF-8. Errors carry line and column
//!   whenever the problem has a position. Nesting depth is bounded by the TOML parser's recursion
//!   limit (tested at the size limit).
//! - Core does no I/O: the caller reads the file and passes the bytes.
//!
//! Threat: a hostile or malformed config file (THREAT_MODEL TM-CF-01). The decoder is fuzzed
//! (`fuzz/fuzz_targets/config_decode.rs`, ROADMAP A6).

use std::fmt;
use std::ops::Range;

use serde::Deserialize;

use crate::error::{Error, ErrorKind};

/// Largest accepted config file.
pub const MAX_CONFIG_BYTES: usize = 1024 * 1024;

/// The schema version this binary reads.
pub const CONFIG_VERSION: u32 = 1;

/// A validated server configuration.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
#[non_exhaustive]
pub struct Config {
    /// Schema version of the file; always [`CONFIG_VERSION`] after decoding.
    pub config_version: u32,
    /// Logging (`[log]`).
    #[serde(default)]
    pub log: LogConfig,
}

impl Default for Config {
    fn default() -> Self {
        Self {
            config_version: CONFIG_VERSION,
            log: LogConfig::default(),
        }
    }
}

/// The `[log]` table.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Deserialize)]
#[serde(deny_unknown_fields)]
#[non_exhaustive]
pub struct LogConfig {
    /// Most verbose level written.
    #[serde(default)]
    pub level: LogLevel,
    /// Output format on standard error.
    #[serde(default)]
    pub format: LogFormat,
}

/// Log verbosity.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum LogLevel {
    /// Errors only.
    Error,
    /// Errors and warnings.
    Warn,
    /// Normal operation (default).
    #[default]
    Info,
    /// Diagnostics.
    Debug,
    /// Everything.
    Trace,
}

/// Log output format.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum LogFormat {
    /// Human-readable lines (default).
    #[default]
    Text,
    /// One JSON object per line.
    Json,
}

/// Why a config file was rejected, with its position when known (1-based).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ConfigError {
    message: String,
    line: Option<usize>,
    column: Option<usize>,
}

impl ConfigError {
    fn new(message: impl Into<String>) -> Self {
        Self {
            message: message.into(),
            line: None,
            column: None,
        }
    }

    fn at(text: &str, offset: usize, message: impl Into<String>) -> Self {
        let (line, column) = line_col(text, offset);
        Self {
            message: message.into(),
            line: Some(line),
            column: Some(column),
        }
    }

    /// The reason, without the position.
    #[must_use]
    pub fn message(&self) -> &str {
        &self.message
    }

    /// 1-based line of the problem, when known.
    #[must_use]
    pub const fn line(&self) -> Option<usize> {
        self.line
    }

    /// 1-based column (in characters) of the problem, when known.
    #[must_use]
    pub const fn column(&self) -> Option<usize> {
        self.column
    }
}

impl fmt::Display for ConfigError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match (self.line, self.column) {
            (Some(l), Some(c)) => write!(f, "line {l}, column {c}: {}", self.message),
            _ => f.write_str(&self.message),
        }
    }
}

impl std::error::Error for ConfigError {}

impl From<ConfigError> for Error {
    fn from(e: ConfigError) -> Self {
        Self::new(ErrorKind::InvalidConfig, e.to_string()).with_source(e)
    }
}

/// 1-based (line, column in characters) of byte `offset`; offsets past the end or inside a
/// character are clamped to the preceding character boundary.
fn line_col(text: &str, offset: usize) -> (usize, usize) {
    let mut line = 1;
    let mut column = 1;
    for (i, ch) in text.char_indices() {
        if i.saturating_add(ch.len_utf8()) > offset {
            break;
        }
        if ch == '\n' {
            line += 1;
            column = 1;
        } else {
            column += 1;
        }
    }
    (line, column)
}

fn from_toml_error(text: &str, err: &toml::de::Error) -> ConfigError {
    match err.span() {
        Some(Range { start, .. }) => ConfigError::at(text, start, err.message()),
        None => ConfigError::new(err.message()),
    }
}

/// Only `config_version`, read leniently so a newer file gets the upgrade message.
#[derive(Deserialize)]
struct VersionProbe {
    config_version: Option<toml::Spanned<i64>>,
}

impl Config {
    /// Decodes a config file's raw bytes.
    ///
    /// # Errors
    ///
    /// A [`ConfigError`] when the input is too large, not UTF-8, not TOML, has an unknown key or
    /// a wrong value, or declares an unsupported `config_version`.
    pub fn from_toml_bytes(bytes: &[u8]) -> Result<Self, ConfigError> {
        check_size(bytes.len())?;
        let text = std::str::from_utf8(bytes).map_err(|e| {
            let valid = bytes.get(..e.valid_up_to()).unwrap_or_default();
            // `valid` is UTF-8 by construction; fall back to no position if not.
            match std::str::from_utf8(valid) {
                Ok(prefix) => ConfigError::at(prefix, prefix.len(), "file is not valid UTF-8"),
                Err(_) => ConfigError::new("file is not valid UTF-8"),
            }
        })?;
        Self::from_toml_str(text)
    }

    /// Decodes config text.
    ///
    /// # Errors
    ///
    /// As [`Config::from_toml_bytes`].
    pub fn from_toml_str(text: &str) -> Result<Self, ConfigError> {
        check_size(text.len())?;
        let probe: VersionProbe = toml::from_str(text).map_err(|e| from_toml_error(text, &e))?;
        let Some(version) = probe.config_version else {
            return Err(ConfigError::new(format!(
                "missing required top-level key `config_version` (it must come before the first [table]; this binary reads version {CONFIG_VERSION})"
            )));
        };
        let at = version.span().start;
        let v = *version.get_ref();
        if v > i64::from(CONFIG_VERSION) {
            return Err(ConfigError::at(
                text,
                at,
                format!(
                    "config_version {v} is newer than this binary supports ({CONFIG_VERSION}); upgrade nerofs-server"
                ),
            ));
        }
        if v != i64::from(CONFIG_VERSION) {
            return Err(ConfigError::at(
                text,
                at,
                format!(
                    "config_version {v} is not valid; this binary reads version {CONFIG_VERSION}"
                ),
            ));
        }
        toml::from_str(text).map_err(|e| from_toml_error(text, &e))
    }
}

fn check_size(len: usize) -> Result<(), ConfigError> {
    if len > MAX_CONFIG_BYTES {
        return Err(ConfigError::new(format!(
            "config is {len} bytes; the limit is {MAX_CONFIG_BYTES}"
        )));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::{CONFIG_VERSION, Config, LogFormat, LogLevel, MAX_CONFIG_BYTES};
    use crate::error::{Error, ErrorKind};

    const EXAMPLE: &str = include_str!("../../../config/nerofs.example.toml");

    #[test]
    fn example_file_decodes_to_the_defaults() {
        let c = Config::from_toml_str(EXAMPLE).unwrap();
        assert_eq!(c, Config::default());
        assert_eq!(c.config_version, CONFIG_VERSION);
    }

    #[test]
    fn minimal_file_uses_defaults() {
        let c = Config::from_toml_str("config_version = 1\n").unwrap();
        assert_eq!(c.log.level, LogLevel::Info);
        assert_eq!(c.log.format, LogFormat::Text);
    }

    #[test]
    fn values_are_read() {
        let c = Config::from_toml_str(
            "config_version = 1\n[log]\nlevel = \"trace\"\nformat = \"json\"\n",
        )
        .unwrap();
        assert_eq!(
            (c.log.level, c.log.format),
            (LogLevel::Trace, LogFormat::Json)
        );
    }

    #[test]
    fn unknown_keys_are_rejected_with_their_line() {
        let top = Config::from_toml_str("config_version = 1\nlistn = \"x\"\n").unwrap_err();
        assert_eq!(top.line(), Some(2), "{top}");
        assert!(top.message().contains("listn"), "{top}");

        let nested =
            Config::from_toml_str("config_version = 1\n\n[log]\nlevl = \"info\"\n").unwrap_err();
        assert_eq!(nested.line(), Some(4), "{nested}");
        assert!(nested.message().contains("levl"), "{nested}");

        let table = Config::from_toml_str("config_version = 1\n[logs]\n").unwrap_err();
        assert!(table.message().contains("logs"), "{table}");
    }

    #[test]
    fn bad_values_are_rejected() {
        for bad in [
            "config_version = 1\n[log]\nlevel = \"loud\"\n",
            "config_version = 1\n[log]\nformat = 3\n",
            "config_version = 1\nlog = 5\n",
            "config_version = \"1\"\n",
            "config_version = 1\nconfig_version = 1\n",
        ] {
            assert!(Config::from_toml_str(bad).is_err(), "{bad:?}");
        }
    }

    #[test]
    fn version_is_required_and_must_be_supported() {
        let missing = Config::from_toml_str("[log]\n").unwrap_err();
        assert!(missing.message().contains("config_version"), "{missing}");

        // Inside a table it is not the top-level key; the message says where it must go.
        let in_table = Config::from_toml_str("[log]\nconfig_version = 1\n").unwrap_err();
        assert!(in_table.message().contains("top-level"), "{in_table}");

        let float = Config::from_toml_str("config_version = 1.0\n").unwrap_err();
        assert_eq!(float.line(), Some(1), "{float}");

        for v in ["0", "-1"] {
            let e = Config::from_toml_str(&format!("config_version = {v}\n")).unwrap_err();
            assert!(e.message().contains("not valid"), "{e}");
        }
    }

    #[test]
    fn newer_version_is_refused_before_unknown_keys() {
        let e = Config::from_toml_str("# new\nconfig_version = 2\nnew_key = true\n[new_table]\n")
            .unwrap_err();
        assert!(e.message().contains("newer"), "{e}");
        assert!(
            e.message().contains('1') && e.message().contains('2'),
            "{e}"
        );
        assert_eq!(e.line(), Some(2), "{e}");
    }

    #[test]
    fn syntax_errors_have_a_position() {
        let e = Config::from_toml_str("config_version = 1\n[log\n").unwrap_err();
        assert_eq!(e.line(), Some(2), "{e}");
        assert!(e.to_string().starts_with("line 2, column "), "{e}");
    }

    #[test]
    fn oversized_and_non_utf8_input_is_rejected() {
        let mut big = b"config_version = 1\n".to_vec();
        big.resize(MAX_CONFIG_BYTES + 1, b'#');
        assert!(
            Config::from_toml_bytes(&big)
                .unwrap_err()
                .message()
                .contains("limit")
        );

        let e = Config::from_toml_bytes(b"config_version = 1\n# \xff\n").unwrap_err();
        assert!(e.message().contains("UTF-8"), "{e}");
        assert_eq!((e.line(), e.column()), (Some(2), Some(3)), "{e}");
    }

    #[test]
    fn deep_nesting_is_bounded_by_the_parser() {
        // Close to the 1 MiB limit, every nesting shape must hit toml's recursion limit (an
        // explicit error), never a stack overflow (THREAT_MODEL TM-CF-01). Checking the message
        // proves the limit exists: an unknown key alone would also give an error.
        let n = 120_000;
        let cases = [
            (
                "dotted key",
                format!("config_version = 1\na{} = 1\n", ".a".repeat(4 * n)),
            ),
            (
                "table header",
                format!("config_version = 1\n[a{}]\n", ".a".repeat(4 * n)),
            ),
            (
                "nested arrays",
                format!(
                    "config_version = 1\nx = {}{}\n",
                    "[".repeat(4 * n),
                    "]".repeat(4 * n)
                ),
            ),
            (
                "inline tables",
                format!(
                    "config_version = 1\nx = {}1{}\n",
                    "{a=".repeat(n),
                    "}".repeat(n)
                ),
            ),
            (
                "before version",
                format!("a{} = 1\nconfig_version = 1\n", ".a".repeat(4 * n)),
            ),
        ];
        for (name, text) in cases {
            assert!(text.len() <= MAX_CONFIG_BYTES, "{name}: {}", text.len());
            let e = Config::from_toml_str(&text).unwrap_err();
            assert!(e.message().contains("recursion"), "{name}: {e}");
        }
    }

    #[test]
    fn line_col_handles_ends_and_multibyte_characters() {
        assert_eq!(super::line_col("ab\ncd", 0), (1, 1));
        assert_eq!(super::line_col("ab\ncd", 3), (2, 1));
        assert_eq!(super::line_col("ab\ncd", 5), (2, 3));
        assert_eq!(super::line_col("ab", 99), (1, 3));
        // 'é' is 2 bytes: offset 1 is inside it and clamps back to its start.
        assert_eq!(super::line_col("éx", 1), (1, 1));
        assert_eq!(super::line_col("éx", 2), (1, 2));
    }

    #[test]
    fn converts_to_core_error() {
        let e: Error = Config::from_toml_str("").unwrap_err().into();
        assert_eq!(e.kind(), ErrorKind::InvalidConfig);
    }
}
