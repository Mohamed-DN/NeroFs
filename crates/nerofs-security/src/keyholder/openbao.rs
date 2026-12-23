// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Mohamed-DN and NeroFS contributors
// Additional permission under AGPL-3.0 section 7: NeroFS Plugin Exception 1.0 (LICENSE-EXCEPTION.md)

//! OpenBao Transit API v1 [`KeyHolder`] (ADR-0014 D7, Q2-06, TM-CX-02).
//!
//! Uses a clean [`OpenBaoTransport`] trait so TLS production transports plug in without changing
//! the Transit protocol logic. The built-in [`LabHttpTransport`] speaks HTTP/1.1 strictly when
//! [`OpenBaoConfig::allow_insecure_http_lab`] is `true`; non-TLS URLs are refused otherwise.

use std::fmt;
use std::io::{Read, Write};
use std::net::TcpStream;
use std::sync::Arc;
use std::time::Duration;

use nerofs_core::id::{DatasetId, WekEpoch};
use nerofs_core::rand::Rng;
use nerofs_core::{Error, ErrorKind, Result};
use serde::{Deserialize, Serialize};
use zeroize::{Zeroize, Zeroizing};

use super::{DestroyReceipt, KeyHolder, KeyHolderCaps};

/// Maximum HTTP response size accepted from OpenBao (1 MiB defensive cap).
const MAX_RESP_BYTES: u64 = 1024 * 1024;

fn reject_ctl_or_ws(s: &str, what: &str) -> Result<()> {
    if s.bytes().any(|b| b <= 0x20 || b == 0x7f) {
        return Err(Error::new(
            ErrorKind::InvalidConfig,
            format!("{what} must not contain control characters or whitespace"),
        ));
    }
    Ok(())
}

fn validate_mount(mount: &str) -> Result<()> {
    let trimmed = mount.trim_matches('/');
    if trimmed.is_empty() {
        return Err(Error::new(
            ErrorKind::InvalidConfig,
            "OpenBao mount must not be empty",
        ));
    }
    reject_ctl_or_ws(trimmed, "OpenBao mount")?;
    if trimmed.contains(['?', '#', '\\'])
        || trimmed.split('/').any(|seg| seg.is_empty() || seg == "..")
    {
        return Err(Error::new(
            ErrorKind::InvalidConfig,
            "OpenBao mount contains invalid path characters",
        ));
    }
    Ok(())
}

/// Redacted wrapper for an OpenBao authentication token.
pub struct OpenBaoToken(String);

impl OpenBaoToken {
    /// Wraps a token string; zeroized on drop and redacted in `Debug`.
    #[must_use]
    pub fn new(token: impl Into<String>) -> Self {
        Self(token.into())
    }

    fn expose(&self) -> &str {
        &self.0
    }
}

impl Drop for OpenBaoToken {
    fn drop(&mut self) {
        self.0.zeroize();
    }
}

impl fmt::Debug for OpenBaoToken {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("OpenBaoToken([REDACTED])")
    }
}

/// Configuration for [`OpenBaoTransitKeyHolder`].
#[derive(Debug)]
pub struct OpenBaoConfig {
    /// Base URL, e.g. `https://openbao.internal:8200` (no trailing slash needed).
    pub base_url: String,
    /// Transit mount path (default `"transit"`).
    pub mount: String,
    /// Authentication token (redacted on `Debug`, zeroized on drop).
    pub token: OpenBaoToken,
    /// Explicit lab-only opt-in to permit plain `http://` endpoints (`TM-CX-02`).
    pub allow_insecure_http_lab: bool,
}

impl OpenBaoConfig {
    /// Validates URL scheme against TLS policy (`TM-CX-02`).
    ///
    /// # Errors
    ///
    /// Returns [`ErrorKind::InvalidConfig`] for plain `http://` without
    /// `allow_insecure_http_lab`, or unsupported URL schemes.
    pub fn validate(&self) -> Result<()> {
        validate_mount(&self.mount)?;
        reject_ctl_or_ws(self.token.expose(), "OpenBao token")?;
        let url = self.base_url.trim_end_matches('/');
        let rest = if let Some(r) = url.strip_prefix("https://") {
            r
        } else if let Some(r) = url.strip_prefix("http://") {
            if !self.allow_insecure_http_lab {
                return Err(Error::new(
                    ErrorKind::InvalidConfig,
                    "OpenBao plain http:// endpoint refused without allow_insecure_http_lab=true (TM-CX-02)",
                ));
            }
            r
        } else {
            return Err(Error::new(
                ErrorKind::InvalidConfig,
                "OpenBao base_url must start with https:// (or http:// with lab opt-in)",
            ));
        };
        let authority = rest.split('/').next().unwrap_or("");
        if authority.is_empty() {
            return Err(Error::new(
                ErrorKind::InvalidConfig,
                "OpenBao base_url missing host",
            ));
        }
        reject_ctl_or_ws(authority, "OpenBao host")?;
        Ok(())
    }
}

/// Raw HTTP response returned by an [`OpenBaoTransport`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HttpResponse {
    /// HTTP status code (e.g. `200`, `204`, `404`).
    pub status: u16,
    /// Response body bytes.
    pub body: Vec<u8>,
}

/// Transport seam for OpenBao HTTP requests (allows mock tests and future TLS clients).
pub trait OpenBaoTransport: Send + Sync {
    /// Sends an HTTP request to `path` (starting with `/v1/...`).
    ///
    /// # Errors
    ///
    /// Returns [`ErrorKind::Io`] on network/timeout failure.
    fn request(
        &self,
        method: &str,
        path: &str,
        token: &str,
        json_body: Option<&str>,
    ) -> Result<HttpResponse>;
}

/// Minimal HTTP/1.1 transport for lab `http://` OpenBao servers only (`TM-CX-02`).
#[derive(Debug, Clone)]
pub struct LabHttpTransport {
    host_port: String,
    host_header: String,
    timeout: Duration,
}

impl LabHttpTransport {
    /// Builds a lab transport from an `http://host:port` URL.
    ///
    /// # Errors
    ///
    /// Returns [`ErrorKind::InvalidConfig`] if `allow_insecure_http_lab` is `false` or URL is invalid.
    pub fn new(base_url: &str, allow_insecure_http_lab: bool) -> Result<Self> {
        if !allow_insecure_http_lab {
            return Err(Error::new(
                ErrorKind::InvalidConfig,
                "LabHttpTransport requires allow_insecure_http_lab=true (TM-CX-02)",
            ));
        }
        let rest = base_url
            .trim_end_matches('/')
            .strip_prefix("http://")
            .ok_or_else(|| {
                Error::new(
                    ErrorKind::InvalidConfig,
                    "LabHttpTransport only supports http:// URLs",
                )
            })?;
        let authority = rest.split('/').next().unwrap_or(rest);
        if authority.is_empty() {
            return Err(Error::new(
                ErrorKind::InvalidConfig,
                "OpenBao URL missing host",
            ));
        }
        reject_ctl_or_ws(authority, "OpenBao host")?;
        let has_port = if let Some(after_bracket) = authority.strip_prefix('[') {
            after_bracket
                .split_once(']')
                .is_some_and(|(_, tail)| tail.starts_with(':'))
        } else {
            authority.contains(':')
        };
        let host_port = if has_port {
            authority.to_owned()
        } else {
            format!("{authority}:80")
        };
        Ok(Self {
            host_port,
            host_header: authority.to_owned(),
            timeout: Duration::from_secs(10),
        })
    }
}

impl OpenBaoTransport for LabHttpTransport {
    fn request(
        &self,
        method: &str,
        path: &str,
        token: &str,
        json_body: Option<&str>,
    ) -> Result<HttpResponse> {
        reject_ctl_or_ws(method, "HTTP method")?;
        reject_ctl_or_ws(path, "HTTP path")?;
        reject_ctl_or_ws(token, "OpenBao token")?;
        let mut stream = TcpStream::connect(&self.host_port)
            .map_err(|e| Error::new(ErrorKind::Io, format!("OpenBao connect failed: {e}")))?;
        stream.set_read_timeout(Some(self.timeout))?;
        stream.set_write_timeout(Some(self.timeout))?;
        let body = json_body.unwrap_or("");
        let mut req = Zeroizing::new(format!(
            "{method} {path} HTTP/1.1\r\nHost: {}\r\nX-Vault-Token: {token}\r\nConnection: close\r\n",
            self.host_header
        ));
        if json_body.is_some() {
            req.push_str("Content-Type: application/json\r\n");
            req.push_str(&format!("Content-Length: {}\r\n", body.len()));
        }
        req.push_str("\r\n");
        req.push_str(body);
        stream.write_all(req.as_bytes())?;
        stream.flush()?;

        let mut raw = Zeroizing::new(Vec::new());
        stream.take(MAX_RESP_BYTES + 1).read_to_end(&mut raw)?;
        if raw.len() as u64 > MAX_RESP_BYTES {
            return Err(Error::new(
                ErrorKind::Io,
                "OpenBao HTTP response exceeded 1 MiB limit",
            ));
        }
        let Some(sep) = raw.windows(4).position(|w| w == b"\r\n\r\n") else {
            return Err(Error::new(
                ErrorKind::Io,
                "malformed HTTP response from OpenBao (missing header separator)",
            ));
        };
        let header_str = std::str::from_utf8(&raw[..sep])
            .map_err(|_| Error::new(ErrorKind::Io, "non-UTF8 HTTP header from OpenBao"))?;
        let mut lines = header_str.lines();
        let status_line = lines
            .next()
            .ok_or_else(|| Error::new(ErrorKind::Io, "empty HTTP response from OpenBao"))?;
        if !status_line.starts_with("HTTP/1.") {
            return Err(Error::new(
                ErrorKind::Io,
                "OpenBao response is not HTTP/1.x",
            ));
        }
        let status: u16 = status_line
            .split_whitespace()
            .nth(1)
            .and_then(|s| s.parse().ok())
            .ok_or_else(|| Error::new(ErrorKind::Io, "invalid HTTP status code from OpenBao"))?;
        let mut body_bytes = &raw[sep + 4..];
        let mut chunked = false;
        let mut content_len: Option<usize> = None;
        for line in lines {
            if let Some((k, v)) = line.split_once(':') {
                let name = k.trim();
                let val = v.trim();
                if name.eq_ignore_ascii_case("transfer-encoding")
                    && val.to_ascii_lowercase().contains("chunked")
                {
                    chunked = true;
                } else if name.eq_ignore_ascii_case("content-length") {
                    content_len = val.parse::<usize>().ok();
                }
            }
        }
        let decoded_body = if chunked {
            return Err(Error::new(
                ErrorKind::Io,
                "LabHttpTransport does not accept chunked transfer encoding",
            ));
        } else if let Some(cl) = content_len {
            if body_bytes.len() < cl {
                return Err(Error::new(
                    ErrorKind::Io,
                    "truncated HTTP response body from OpenBao",
                ));
            }
            body_bytes = &body_bytes[..cl];
            body_bytes.to_vec()
        } else {
            body_bytes.to_vec()
        };
        Ok(HttpResponse {
            status,
            body: decoded_body,
        })
    }
}

/// Destroy-capable [`KeyHolder`] backed by OpenBao's Transit secrets engine (API v1).
pub struct OpenBaoTransitKeyHolder {
    config: OpenBaoConfig,
    transport: Arc<dyn OpenBaoTransport>,
}

impl fmt::Debug for OpenBaoTransitKeyHolder {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("OpenBaoTransitKeyHolder")
            .field("base_url", &self.config.base_url)
            .field("mount", &self.config.mount)
            .field("token", &self.config.token)
            .finish()
    }
}

impl OpenBaoTransitKeyHolder {
    /// Creates a new OpenBao Transit key holder using a supplied [`OpenBaoTransport`].
    ///
    /// # Errors
    ///
    /// Returns [`ErrorKind::InvalidConfig`] if `config` violates TLS policy.
    pub fn with_transport(
        config: OpenBaoConfig,
        transport: Arc<dyn OpenBaoTransport>,
    ) -> Result<Self> {
        config.validate()?;
        Ok(Self { config, transport })
    }

    fn key_name(dataset_id: DatasetId, epoch: WekEpoch) -> String {
        format!("nerofs-wek-{dataset_id}-{}", epoch.get())
    }

    fn mount(&self) -> &str {
        self.config.mount.trim_matches('/')
    }

    fn call(&self, method: &str, path: &str, json_body: Option<&str>) -> Result<HttpResponse> {
        self.transport
            .request(method, path, self.config.token.expose(), json_body)
    }

    /// Asks OpenBao whether key `name` exists. Only 200 and 404 are answers; everything else
    /// (sealed server, missing policy, proxy error) is an error.
    fn key_exists(&self, name: &str) -> Result<bool> {
        let mount = self.mount();
        let resp = self.call("GET", &format!("/v1/{mount}/keys/{name}"), None)?;
        match resp.status {
            200 => Ok(true),
            404 => Ok(false),
            other => Err(Error::new(
                ErrorKind::Io,
                format!("OpenBao probe key {name} returned HTTP {other}"),
            )),
        }
    }

    /// Creates key `name` with the parameters of a wrapping key.
    fn create_key(&self, name: &str) -> Result<()> {
        let mount = self.mount();
        let body = serde_json::to_string(&CreateKeyReq {
            key_type: "aes256-gcm96",
            derived: true,
            exportable: false,
            allow_plaintext_backup: false,
        })
        .map_err(|e| Error::new(ErrorKind::Io, format!("serialize create req: {e}")))?;
        let resp = self.call("POST", &format!("/v1/{mount}/keys/{name}"), Some(&body))?;
        if resp.status != 200 && resp.status != 204 {
            return Err(Error::new(
                ErrorKind::Io,
                format!("OpenBao create key {name} failed with HTTP {}", resp.status),
            ));
        }
        Ok(())
    }

    /// The error for a refused encrypt or decrypt request. The server answers 400 both for an absent
    /// key and for a ciphertext or context that does not fit, so the key is looked up.
    fn refused(&self, name: &str, operation: &str) -> Error {
        match self.key_exists(name) {
            Ok(false) => Error::new(ErrorKind::NotFound, format!("OpenBao WEK {name} not found")),
            Ok(true) => Error::new(
                ErrorKind::Corrupt,
                format!("OpenBao {operation} {name} rejected ciphertext or context"),
            ),
            Err(e) => e,
        }
    }

    /// Sets `deletion_allowed` on key `name`; the server refuses to delete a key without it.
    fn allow_deletion(&self, name: &str) -> Result<()> {
        let mount = self.mount();
        let cfg = serde_json::to_string(&KeyConfigReq {
            deletion_allowed: true,
        })
        .map_err(|e| Error::new(ErrorKind::Io, format!("serialize config req: {e}")))?;
        let resp = self.call(
            "POST",
            &format!("/v1/{mount}/keys/{name}/config"),
            Some(&cfg),
        )?;
        if resp.status != 200 && resp.status != 204 {
            return Err(Error::new(
                ErrorKind::Io,
                format!(
                    "OpenBao enable deletion on {name} failed with HTTP {}",
                    resp.status
                ),
            ));
        }
        Ok(())
    }
}

#[derive(Serialize)]
struct CreateKeyReq {
    #[serde(rename = "type")]
    key_type: &'static str,
    derived: bool,
    exportable: bool,
    allow_plaintext_backup: bool,
}

#[derive(Serialize)]
struct KeyConfigReq {
    deletion_allowed: bool,
}

#[derive(Serialize)]
struct EncryptReq {
    plaintext: String,
    context: String,
}

#[derive(Serialize)]
struct DecryptReq {
    ciphertext: String,
    context: String,
}

#[derive(Deserialize)]
struct VaultEnvelope<T> {
    data: T,
}

#[derive(Deserialize)]
struct EncryptData {
    ciphertext: String,
}

#[derive(Deserialize)]
struct DecryptData {
    plaintext: String,
}

impl KeyHolder for OpenBaoTransitKeyHolder {
    fn capabilities(&self) -> KeyHolderCaps {
        KeyHolderCaps {
            kind: "openbao-transit",
            can_confirm_destroy: true,
        }
    }

    fn create_wek(&self, dataset_id: DatasetId, epoch: WekEpoch, _rng: &mut dyn Rng) -> Result<()> {
        let name = Self::key_name(dataset_id, epoch);

        // Only a 404 counts as absent; any other status surfaces as an error.
        if self.key_exists(&name)? {
            return Err(Error::new(
                ErrorKind::AlreadyExists,
                format!("OpenBao WEK {name} already exists"),
            ));
        }

        self.create_key(&name)?;
        self.allow_deletion(&name)
    }

    fn wek_exists(&self, dataset_id: DatasetId, epoch: WekEpoch) -> Result<bool> {
        self.key_exists(&Self::key_name(dataset_id, epoch))
    }

    fn wrap(
        &self,
        dataset_id: DatasetId,
        epoch: WekEpoch,
        aad: &[u8],
        plaintext: &[u8],
        _rng: &mut dyn Rng,
    ) -> Result<Vec<u8>> {
        let name = Self::key_name(dataset_id, epoch);
        let mount = self.mount();
        let body = Zeroizing::new(
            serde_json::to_string(&EncryptReq {
                plaintext: base64_encode(plaintext),
                context: base64_encode(aad),
            })
            .map_err(|e| Error::new(ErrorKind::Io, format!("serialize encrypt req: {e}")))?,
        );
        // OpenBao creates a missing key when the token may, and what a lost key had wrapped would be lost
        // without a word.
        if !self.key_exists(&name)? {
            return Err(Error::new(
                ErrorKind::NotFound,
                format!("OpenBao WEK {name} not found"),
            ));
        }
        let resp = self.call("POST", &format!("/v1/{mount}/encrypt/{name}"), Some(&body))?;
        if resp.status == 404 {
            return Err(Error::new(
                ErrorKind::NotFound,
                format!("OpenBao WEK {name} not found"),
            ));
        }
        if resp.status == 400 {
            return Err(self.refused(&name, "encrypt"));
        }
        if resp.status != 200 {
            return Err(Error::new(
                ErrorKind::Io,
                format!("OpenBao encrypt {name} failed with HTTP {}", resp.status),
            ));
        }
        let env: VaultEnvelope<EncryptData> = serde_json::from_slice(&resp.body)
            .map_err(|e| Error::new(ErrorKind::Corrupt, format!("bad OpenBao JSON: {e}")))?;
        Ok(env.data.ciphertext.into_bytes())
    }

    fn unwrap(
        &self,
        dataset_id: DatasetId,
        epoch: WekEpoch,
        aad: &[u8],
        wrapped: &[u8],
    ) -> Result<Vec<u8>> {
        let name = Self::key_name(dataset_id, epoch);
        let mount = self.mount();
        let ct = std::str::from_utf8(wrapped)
            .map_err(|_| Error::new(ErrorKind::Corrupt, "OpenBao ciphertext is not UTF-8"))?;
        let body = serde_json::to_string(&DecryptReq {
            ciphertext: ct.to_owned(),
            context: base64_encode(aad),
        })
        .map_err(|e| Error::new(ErrorKind::Io, format!("serialize decrypt req: {e}")))?;
        let resp = self.call("POST", &format!("/v1/{mount}/decrypt/{name}"), Some(&body))?;
        if resp.status == 404 {
            return Err(Error::new(
                ErrorKind::NotFound,
                format!("OpenBao WEK {name} not found"),
            ));
        }
        if resp.status == 400 {
            return Err(self.refused(&name, "decrypt"));
        }
        if resp.status != 200 {
            return Err(Error::new(
                ErrorKind::Io,
                format!("OpenBao decrypt {name} failed with HTTP {}", resp.status),
            ));
        }
        let env: VaultEnvelope<DecryptData> = serde_json::from_slice(&resp.body)
            .map_err(|e| Error::new(ErrorKind::Corrupt, format!("bad OpenBao JSON: {e}")))?;
        let plain_b64 = Zeroizing::new(env.data.plaintext);
        let mut resp_body = resp.body;
        resp_body.zeroize();
        base64_decode(&plain_b64)
    }

    fn destroy_wek(&self, dataset_id: DatasetId, epoch: WekEpoch) -> Result<DestroyReceipt> {
        let name = Self::key_name(dataset_id, epoch);
        let mount = self.mount();
        // The server removes a key in two writes: first its policy, then the archive that holds the key
        // bytes. If the second one failed, the key already looks absent although the bytes are there.
        // Creating the key again replaces the archive, and deleting it then removes both. So a
        // confirmation always rests on a deletion that succeeded in this call (WP-2.5d).
        if !self.key_exists(&name)? {
            self.create_key(&name)?;
        }
        // A crash between key creation and its config call leaves a key without `deletion_allowed`,
        // which could never be deleted; set it again.
        self.allow_deletion(&name)?;
        let del = self.call("DELETE", &format!("/v1/{mount}/keys/{name}"), None)?;
        if del.status != 200 && del.status != 204 {
            return Err(Error::new(
                ErrorKind::Io,
                format!("OpenBao delete {name} failed with HTTP {}", del.status),
            ));
        }
        if self.key_exists(&name)? {
            return Err(Error::new(
                ErrorKind::Io,
                format!("OpenBao still reports key {name} after its deletion"),
            ));
        }
        Ok(DestroyReceipt {
            confirmed: true,
            holder_kind: "openbao-transit".to_owned(),
            detail: format!("OpenBao confirmed key {name} deleted (GET returned 404)"),
        })
    }
}

const B64_TABLE: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

/// Standard RFC 4648 base64 encoder (no line wraps).
#[must_use]
pub fn base64_encode(input: &[u8]) -> String {
    let mut out = String::with_capacity(input.len().div_ceil(3) * 4);
    for chunk in input.chunks(3) {
        let b0 = u32::from(chunk[0]);
        let b1 = u32::from(*chunk.get(1).unwrap_or(&0));
        let b2 = u32::from(*chunk.get(2).unwrap_or(&0));
        let n = (b0 << 16) | (b1 << 8) | b2;
        out.push(B64_TABLE[((n >> 18) & 0x3F) as usize] as char);
        out.push(B64_TABLE[((n >> 12) & 0x3F) as usize] as char);
        if chunk.len() > 1 {
            out.push(B64_TABLE[((n >> 6) & 0x3F) as usize] as char);
        } else {
            out.push('=');
        }
        if chunk.len() > 2 {
            out.push(B64_TABLE[(n & 0x3F) as usize] as char);
        } else {
            out.push('=');
        }
    }
    out
}

fn b64_val(b: u8) -> Option<u32> {
    match b {
        b'A'..=b'Z' => Some(u32::from(b - b'A')),
        b'a'..=b'z' => Some(u32::from(b - b'a') + 26),
        b'0'..=b'9' => Some(u32::from(b - b'0') + 52),
        b'+' => Some(62),
        b'/' => Some(63),
        _ => None,
    }
}

/// Standard RFC 4648 base64 decoder.
///
/// # Errors
///
/// Returns [`ErrorKind::Corrupt`] on invalid length, characters, or padding.
pub fn base64_decode(input: &str) -> Result<Vec<u8>> {
    let bytes = input.as_bytes();
    if bytes.is_empty() {
        return Ok(Vec::new());
    }
    if !bytes.len().is_multiple_of(4) {
        return Err(Error::new(ErrorKind::Corrupt, "invalid base64 length"));
    }
    let mut out = Vec::with_capacity((bytes.len() / 4) * 3);
    for (idx, chunk) in bytes.as_chunks::<4>().0.iter().enumerate() {
        let is_last = idx + 1 == bytes.len() / 4;
        let v0 = b64_val(chunk[0]).ok_or_else(|| Error::new(ErrorKind::Corrupt, "bad base64"))?;
        let v1 = b64_val(chunk[1]).ok_or_else(|| Error::new(ErrorKind::Corrupt, "bad base64"))?;
        let p2 = chunk[2] == b'=';
        let p3 = chunk[3] == b'=';
        if (p2 || p3) && !is_last {
            return Err(Error::new(ErrorKind::Corrupt, "misplaced base64 padding"));
        }
        if p2 && !p3 {
            return Err(Error::new(ErrorKind::Corrupt, "invalid base64 padding"));
        }
        let v2 = if p2 {
            0
        } else {
            b64_val(chunk[2]).ok_or_else(|| Error::new(ErrorKind::Corrupt, "bad base64"))?
        };
        let v3 = if p3 {
            0
        } else {
            b64_val(chunk[3]).ok_or_else(|| Error::new(ErrorKind::Corrupt, "bad base64"))?
        };
        // Reject non-zero unused padding bits (RFC 4648 §3.5).
        if (p2 && (v1 & 0x0F) != 0) || (!p2 && p3 && (v2 & 0x03) != 0) {
            return Err(Error::new(
                ErrorKind::Corrupt,
                "non-zero base64 padding bits",
            ));
        }
        let n = (v0 << 18) | (v1 << 12) | (v2 << 6) | v3;
        out.push(((n >> 16) & 0xFF) as u8);
        if !p2 {
            out.push(((n >> 8) & 0xFF) as u8);
        }
        if !p3 {
            out.push((n & 0xFF) as u8);
        }
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;
    use std::net::TcpListener;
    use std::sync::Mutex;

    use super::*;
    use nerofs_core::rand::SeededRng;

    #[test]
    fn base64_rfc4648_vectors() {
        assert_eq!(base64_encode(b""), "");
        assert_eq!(base64_encode(b"f"), "Zg==");
        assert_eq!(base64_encode(b"fo"), "Zm8=");
        assert_eq!(base64_encode(b"foo"), "Zm9v");
        assert_eq!(base64_encode(b"foobar"), "Zm9vYmFy");
        for sample in [b"".as_slice(), b"f", b"fo", b"foo", b"foob", b"foobar"] {
            assert_eq!(base64_decode(&base64_encode(sample)).unwrap(), sample);
        }
        assert!(base64_decode("abc").is_err());
        assert!(base64_decode("ab=d").is_err());
    }

    #[test]
    fn refuses_plain_http_without_lab_flag_and_redacts_token() {
        let cfg = OpenBaoConfig {
            base_url: "http://127.0.0.1:8200".to_owned(),
            mount: "transit".to_owned(),
            token: OpenBaoToken::new("super-secret-token"),
            allow_insecure_http_lab: false,
        };
        let dbg = format!("{cfg:?}");
        assert!(!dbg.contains("super-secret-token"));
        assert_eq!(cfg.validate().unwrap_err().kind(), ErrorKind::InvalidConfig);
        assert!(LabHttpTransport::new("http://127.0.0.1:8200", false).is_err());
        // Reject CRLF injection in token and mount, and empty authority.
        let crlf_tok = OpenBaoConfig {
            base_url: "https://bao.example:8200".to_owned(),
            mount: "transit".to_owned(),
            token: OpenBaoToken::new("bad\r\nX-Injected: 1"),
            allow_insecure_http_lab: false,
        };
        assert_eq!(
            crlf_tok.validate().unwrap_err().kind(),
            ErrorKind::InvalidConfig
        );
        let bad_mount = OpenBaoConfig {
            base_url: "https://bao.example:8200".to_owned(),
            mount: "transit/../sys".to_owned(),
            token: OpenBaoToken::new("ok"),
            allow_insecure_http_lab: false,
        };
        assert_eq!(
            bad_mount.validate().unwrap_err().kind(),
            ErrorKind::InvalidConfig
        );
        let empty_host = OpenBaoConfig {
            base_url: "https://".to_owned(),
            mount: "transit".to_owned(),
            token: OpenBaoToken::new("ok"),
            allow_insecure_http_lab: false,
        };
        assert_eq!(
            empty_host.validate().unwrap_err().kind(),
            ErrorKind::InvalidConfig
        );
        // Non-zero base64 padding bits rejected.
        assert!(base64_decode("AB==").is_err());
        assert!(base64_decode("AAB=").is_err());
    }

    /// Keys of the mock server. As upstream, the key bytes live in an archive apart from the policy.
    #[derive(Default)]
    struct MockKeys {
        /// Whether deletion is allowed, by key name.
        policy: BTreeMap<String, bool>,
        archive: std::collections::BTreeSet<String>,
        /// The next DELETE removes the policy and then fails.
        fail_archive_delete: bool,
    }

    #[test]
    fn end_to_end_against_local_mock_openbao_http_server() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let keys: Arc<Mutex<MockKeys>> = Arc::new(Mutex::new(MockKeys::default()));
        let server_keys = Arc::clone(&keys);

        let handle = std::thread::spawn(move || {
            for stream in listener.incoming().flatten() {
                let mut stream = stream;
                let mut buf = [0u8; 8192];
                let n = stream.read(&mut buf).unwrap_or(0);
                if n == 0 {
                    continue;
                }
                let req = String::from_utf8_lossy(&buf[..n]).to_string();
                let mut parts = req.split("\r\n\r\n");
                let head = parts.next().unwrap_or("");
                let body = parts.next().unwrap_or("");
                assert!(head.contains("X-Vault-Token: lab-tok"));
                let mut first = head.lines().next().unwrap_or("").split_whitespace();
                let method = first.next().unwrap_or("");
                let path = first.next().unwrap_or("");

                let (status, resp_body) = handle_mock(&server_keys, method, path, body);
                let resp = format!(
                    "HTTP/1.1 {status} OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{resp_body}",
                    resp_body.len()
                );
                let _ = stream.write_all(resp.as_bytes());
            }
        });

        let url = format!("http://{addr}");
        let transport = Arc::new(LabHttpTransport::new(&url, true).unwrap());
        let holder = OpenBaoTransitKeyHolder::with_transport(
            OpenBaoConfig {
                base_url: url,
                mount: "transit".to_owned(),
                token: OpenBaoToken::new("lab-tok"),
                allow_insecure_http_lab: true,
            },
            transport,
        )
        .unwrap();
        let ds = DatasetId::from_bytes([0x55; 16]);
        let ep = WekEpoch::INITIAL;
        let mut rng = SeededRng::new(1);

        assert!(holder.capabilities().can_confirm_destroy);
        holder.create_wek(ds, ep, &mut rng).unwrap();
        assert_eq!(
            holder.create_wek(ds, ep, &mut rng).unwrap_err().kind(),
            ErrorKind::AlreadyExists
        );

        assert!(holder.wek_exists(ds, ep).unwrap());
        assert!(!holder.wek_exists(ds, WekEpoch::new(2)).unwrap());

        let wrapped = holder
            .wrap(ds, ep, b"aad-x", b"secret-kd-32", &mut rng)
            .unwrap();
        assert_eq!(
            holder.unwrap(ds, ep, b"aad-x", &wrapped).unwrap(),
            b"secret-kd-32"
        );
        assert_eq!(
            holder
                .unwrap(ds, ep, b"aad-y", &wrapped)
                .unwrap_err()
                .kind(),
            ErrorKind::Corrupt
        );

        // As after a crash between key creation and its config call: deletion is not allowed yet.
        for allowed in keys.lock().unwrap().policy.values_mut() {
            *allowed = false;
        }
        // The server fails half way: the key looks absent, but its bytes are still stored.
        keys.lock().unwrap().fail_archive_delete = true;
        assert!(holder.destroy_wek(ds, ep).is_err());
        assert!(!holder.wek_exists(ds, ep).unwrap());
        assert_eq!(keys.lock().unwrap().archive.len(), 1);
        // The confirmation comes only once they are gone.
        assert!(holder.destroy_wek(ds, ep).unwrap().confirmed);
        assert!(keys.lock().unwrap().archive.is_empty());
        // Repeating the request is harmless and gives the same answer.
        assert!(holder.destroy_wek(ds, ep).unwrap().confirmed);
        assert_eq!(
            holder
                .unwrap(ds, ep, b"aad-x", &wrapped)
                .unwrap_err()
                .kind(),
            ErrorKind::NotFound
        );
        let wrap = holder.wrap(ds, ep, b"aad-x", b"secret-kd-32", &mut rng);
        assert_eq!(wrap.unwrap_err().kind(), ErrorKind::NotFound);
        assert!(keys.lock().unwrap().archive.is_empty());
        drop(holder);
        drop(handle);
    }

    fn handle_mock(keys: &Mutex<MockKeys>, method: &str, path: &str, body: &str) -> (u16, String) {
        let mut map = keys.lock().unwrap();
        if let Some(rest) = path.strip_prefix("/v1/transit/keys/") {
            if let Some(name) = rest.strip_suffix("/config") {
                if method == "POST"
                    && let Some(allowed) = map.policy.get_mut(name)
                {
                    *allowed = body.contains("true");
                    return (204, String::new());
                }
                return (404, String::new());
            }
            return match method {
                "GET" if map.policy.contains_key(rest) => (200, "{}".to_owned()),
                "GET" => (404, String::new()),
                "POST" => {
                    map.policy.insert(rest.to_owned(), false);
                    map.archive.insert(rest.to_owned());
                    (204, String::new())
                }
                "DELETE" if map.policy.get(rest) == Some(&true) => {
                    map.policy.remove(rest);
                    if std::mem::take(&mut map.fail_archive_delete) {
                        return (500, String::new());
                    }
                    map.archive.remove(rest);
                    (204, String::new())
                }
                "DELETE" => (400, String::new()),
                _ => (405, String::new()),
            };
        }
        if let Some(name) = path.strip_prefix("/v1/transit/encrypt/") {
            // Like OpenBao for a token that may create keys.
            if !map.policy.contains_key(name) {
                map.policy.insert(name.to_owned(), false);
                map.archive.insert(name.to_owned());
            }
            let v: serde_json::Value = serde_json::from_str(body).unwrap();
            let pt = v["plaintext"].as_str().unwrap();
            let ctx = v["context"].as_str().unwrap();
            let ct = format!("vault:v1:{ctx}:{pt}");
            return (
                200,
                serde_json::json!({ "data": { "ciphertext": ct } }).to_string(),
            );
        }
        if let Some(name) = path.strip_prefix("/v1/transit/decrypt/") {
            if !map.policy.contains_key(name) {
                return (400, String::new());
            }
            let v: serde_json::Value = serde_json::from_str(body).unwrap();
            let ct = v["ciphertext"].as_str().unwrap();
            let ctx = v["context"].as_str().unwrap();
            let Some(rest) = ct.strip_prefix("vault:v1:") else {
                return (400, String::new());
            };
            let Some((got_ctx, pt)) = rest.split_once(':') else {
                return (400, String::new());
            };
            if got_ctx != ctx {
                return (400, String::new());
            }
            return (
                200,
                serde_json::json!({ "data": { "plaintext": pt } }).to_string(),
            );
        }
        (404, String::new())
    }
}
