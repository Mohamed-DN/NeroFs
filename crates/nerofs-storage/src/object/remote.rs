// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Mohamed-DN and NeroFS contributors
// Additional permission under AGPL-3.0 section 7: NeroFS Plugin Exception 1.0 (LICENSE-EXCEPTION.md)

//! Remote object store contract (`RemoteStore`), TLS/credential configuration (`S3Config`,
//! `RemoteSecret`), and deterministic fault-injection simulator (`SimRemote`) (`WP-2.2a`,
//! `TM-CX-02`, `TM-CR-05`, `TM-CR-08`, `TM-RP-02`, `T-C5`).

use std::fmt;
use std::time::Duration;

use nerofs_core::Result;
use nerofs_core::{Error, ErrorKind};
use zeroize::Zeroize;

/// Redacted, zeroized-on-drop wrapper for remote backend credentials (`TM-CR-05`).
pub struct RemoteSecret(String);

impl RemoteSecret {
    /// Wraps a credential string; zeroized on drop and redacted in `Debug`.
    #[must_use]
    pub fn new(value: impl Into<String>) -> Self {
        Self(value.into())
    }

    /// Exposes the raw secret strictly for signing/transport construction. Never log the result.
    #[must_use]
    pub fn expose_secret(&self) -> &str {
        &self.0
    }

    /// Returns whether the wrapped secret is empty.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }
}

impl Drop for RemoteSecret {
    fn drop(&mut self) {
        self.0.zeroize();
    }
}

impl fmt::Debug for RemoteSecret {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("RemoteSecret([REDACTED])")
    }
}

fn reject_ctl_or_ws(s: &str, what: &str) -> Result<()> {
    if s.bytes().any(|b| b <= 0x20 || b == 0x7f) {
        return Err(Error::new(
            ErrorKind::InvalidConfig,
            format!("{what} must not contain control characters or whitespace"),
        ));
    }
    Ok(())
}

/// Configuration for the S3-compatible remote object store driver (`Q2-21`, `TM-CX-02`, `TM-CR-05`).
///
/// There is intentionally **no** TLS certificate verification bypass switch (`TM-CR-08`).
#[derive(Debug)]
pub struct S3Config {
    /// Endpoint URL, e.g. `https://s3.example.com` (plain `http://` refused without lab opt-in).
    pub endpoint: String,
    /// Target bucket name.
    pub bucket: String,
    /// AWS region (or S3-compatible region string such as `"us-east-1"`).
    pub region: String,
    /// Optional key prefix within the bucket (must not contain `..`).
    pub prefix: String,
    /// Access key ID (redacted in `Debug`, zeroized on drop).
    pub access_key_id: RemoteSecret,
    /// Secret access key (redacted in `Debug`, zeroized on drop).
    pub secret_access_key: RemoteSecret,
    /// Optional temporary session token (redacted in `Debug`, zeroized on drop).
    pub session_token: Option<RemoteSecret>,
    /// Explicit lab-only opt-in allowing plain `http://` endpoints (`TM-CX-02`).
    pub allow_insecure_http_lab: bool,
    /// Use path-style addressing (`http(s)://endpoint/bucket/key`) for MinIO/RustFS compatibility.
    pub force_path_style: bool,
    /// Per-request timeout.
    pub request_timeout: Duration,
    /// PEM certificates trusted in addition to the system's, for a store with a private CA.
    pub ca_pem: Option<Vec<u8>>,
}

impl S3Config {
    /// Validates TLS, URL, path-prefix, and credential invariants (`TM-CX-02`, `TM-CR-05`).
    ///
    /// # Errors
    ///
    /// [`ErrorKind::InvalidConfig`] on plain `http://` without `allow_insecure_http_lab`, invalid
    /// URL/bucket/prefix/region, control characters, or empty credentials.
    pub fn validate(&self) -> Result<()> {
        let ep = self.endpoint.trim_end_matches('/');
        reject_ctl_or_ws(ep, "S3 endpoint")?;
        let rest = if let Some(r) = ep.strip_prefix("https://") {
            r
        } else if let Some(r) = ep.strip_prefix("http://") {
            if !self.allow_insecure_http_lab {
                return Err(Error::new(
                    ErrorKind::InvalidConfig,
                    "S3 plain http:// endpoint refused without allow_insecure_http_lab=true (TM-CX-02)",
                ));
            }
            r
        } else {
            return Err(Error::new(
                ErrorKind::InvalidConfig,
                "S3 endpoint must start with https:// (or http:// with lab opt-in)",
            ));
        };
        let authority = rest.split('/').next().unwrap_or("");
        if authority.is_empty() {
            return Err(Error::new(
                ErrorKind::InvalidConfig,
                "S3 endpoint missing host",
            ));
        }
        reject_ctl_or_ws(authority, "S3 endpoint host")?;
        // `Debug` prints the endpoint, so credentials must not hide in it.
        if authority.contains('@') || rest.contains(['?', '#']) {
            return Err(Error::new(
                ErrorKind::InvalidConfig,
                "S3 endpoint must not contain user information, a query or a fragment",
            ));
        }
        if self.bucket.is_empty() || self.bucket.contains('/') {
            return Err(Error::new(
                ErrorKind::InvalidConfig,
                "S3 bucket must be non-empty and contain no '/'",
            ));
        }
        reject_ctl_or_ws(&self.bucket, "S3 bucket")?;
        if self.region.is_empty() {
            return Err(Error::new(
                ErrorKind::InvalidConfig,
                "S3 region must not be empty",
            ));
        }
        reject_ctl_or_ws(&self.region, "S3 region")?;
        let trimmed_prefix = self.prefix.trim_matches('/');
        if !trimmed_prefix.is_empty() {
            reject_ctl_or_ws(trimmed_prefix, "S3 prefix")?;
            if trimmed_prefix.contains(['?', '#', '\\'])
                || trimmed_prefix
                    .split('/')
                    .any(|seg| seg.is_empty() || seg == "..")
            {
                return Err(Error::new(
                    ErrorKind::InvalidConfig,
                    "S3 prefix contains invalid path segments",
                ));
            }
        }
        if self.access_key_id.is_empty() || self.secret_access_key.is_empty() {
            return Err(Error::new(
                ErrorKind::InvalidConfig,
                "S3 credentials must not be empty",
            ));
        }
        reject_ctl_or_ws(self.access_key_id.expose_secret(), "S3 access_key_id")?;
        reject_ctl_or_ws(
            self.secret_access_key.expose_secret(),
            "S3 secret_access_key",
        )?;
        if let Some(tok) = &self.session_token {
            reject_ctl_or_ws(tok.expose_secret(), "S3 session_token")?;
        }
        if self.request_timeout.is_zero() {
            return Err(Error::new(
                ErrorKind::InvalidConfig,
                "S3 request_timeout must be non-zero",
            ));
        }
        Ok(())
    }
}

/// Capabilities reported by a [`RemoteStore`] implementation.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RemoteCaps {
    /// Supports HTTP byte-range GET reads.
    pub ranged_reads: bool,
    /// Supports conditional `if-not-exists` PUT (`PutMode::Create`).
    pub conditional_put: bool,
    /// Supports backend object versioning / lock metadata.
    pub versioning: bool,
}

/// Options controlling object upload semantics.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct PutOpts {
    /// Refuse overwriting an existing key with [`ErrorKind::AlreadyExists`].
    pub if_not_exists: bool,
}

/// Receipt returned by [`RemoteStore::put_object`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PutReceipt {
    /// Backend ETag / content revision marker.
    pub etag: String,
    /// Optional backend version id.
    pub version_id: Option<String>,
    /// Stored object size in bytes.
    pub size: u64,
}

/// Metadata summary returned by `head_object` and `list_objects`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ObjectMeta {
    /// Logical object key.
    pub key: String,
    /// Stored object size in bytes.
    pub size: u64,
    /// Backend ETag / revision marker.
    pub etag: String,
    /// Optional backend version id.
    pub version_id: Option<String>,
}

/// Coarse health status of a remote store.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RemoteHealth {
    /// Reachable and operating normally.
    Healthy,
    /// Experiencing transient errors.
    Degraded,
    /// Unreachable (offline mode active).
    Unavailable,
}

/// Synchronous object-storage trait exposed by the remote tier (`STORAGE_ENGINE_DESIGN.md` §8).
///
/// Implementations that use async I/O (such as `S3RemoteStore`) run their runtime on a dedicated
/// private thread (`Q2-21`).
pub trait RemoteStore: Send + Sync {
    /// Capabilities advertised by this store.
    fn caps(&self) -> RemoteCaps;

    /// Uploads `body` under `key`.
    ///
    /// # Errors
    ///
    /// `AlreadyExists` when `opts.if_not_exists` is set and `key` exists; `Unavailable` on
    /// transient network/5xx/timeout failures; `Io` on other backend failures.
    fn put_object(&self, key: &str, body: &[u8], opts: PutOpts) -> Result<PutReceipt>;

    /// Reads exactly `len` bytes starting at `start` from `key`.
    ///
    /// # Errors
    ///
    /// `NotFound` if missing; `Corrupt` if shorter than requested; `Unavailable` if unreachable.
    fn get_range(&self, key: &str, start: u64, len: usize) -> Result<Vec<u8>>;

    /// Reads the entire object body for `key`.
    ///
    /// # Errors
    ///
    /// `NotFound` if missing; `Unavailable` if unreachable.
    fn get_object(&self, key: &str) -> Result<Vec<u8>>;

    /// Retrieves metadata for `key` without fetching the body.
    ///
    /// # Errors
    ///
    /// `NotFound` if missing; `Unavailable` if unreachable.
    fn head_object(&self, key: &str) -> Result<ObjectMeta>;

    /// Deletes `key` (idempotent if already absent).
    ///
    /// # Errors
    ///
    /// `Unavailable` if unreachable; `Io` on backend failure.
    fn delete_object(&self, key: &str) -> Result<()>;

    /// Lists up to `limit` objects matching `prefix`, strictly after `after` in lexicographic order.
    ///
    /// # Errors
    ///
    /// `Unavailable` if unreachable; `Io` on backend failure.
    fn list_objects(
        &self,
        prefix: &str,
        after: Option<&str>,
        limit: usize,
    ) -> Result<Vec<ObjectMeta>>;

    /// Current coarse health report.
    fn health(&self) -> RemoteHealth;
}

#[cfg(any(test, feature = "test-util"))]
mod sim {
    use std::collections::{BTreeMap, VecDeque};
    use std::sync::{Arc, Mutex, MutexGuard};

    use nerofs_core::crypto::unkeyed_tag;
    use nerofs_core::{Error, ErrorKind, Result};

    use super::{ObjectMeta, PutOpts, PutReceipt, RemoteCaps, RemoteHealth, RemoteStore};
    use crate::object::damage::RawDamage;

    /// Fault injection modes for [`SimRemote`] (`T-C5`, `TM-RP-02`).
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub enum RemoteFault {
        /// Request times out without storing/returning data (`ErrorKind::Unavailable`).
        Timeout,
        /// Remote returns HTTP 5xx (`ErrorKind::Unavailable`).
        ServerError5xx,
        /// Upload stores only the first `prefix` bytes, then fails with `ErrorKind::Unavailable`.
        PartialUpload(usize),
        /// Upload succeeds and stores the full object durably, then returns `ErrorKind::Unavailable`.
        LostAck,
        /// Range/full GET XORs one byte in the returned copy (`INV-6`).
        CorruptGetByte {
            /// Byte offset inside the returned slice.
            offset: usize,
            /// XOR mask applied to that byte.
            xor: u8,
        },
        /// Range/full GET truncates the returned slice to `len` bytes.
        TruncateGet(usize),
    }

    /// Immutable snapshot of one stored object version (for `sec_remote_ciphertext` & rollback).
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub struct StoredVersion {
        /// Logical object key.
        pub key: String,
        /// Version identifier (monotonic per key).
        pub version_id: String,
        /// Synthetic content ETag.
        pub etag: String,
        /// Exact stored bytes.
        pub bytes: Vec<u8>,
    }

    #[derive(Debug, Default)]
    struct State {
        objects: BTreeMap<String, Vec<StoredVersion>>,
        offline: bool,
        next_version: u64,
        put_faults: VecDeque<RemoteFault>,
        get_faults: VecDeque<RemoteFault>,
        head_faults: VecDeque<RemoteFault>,
    }

    impl State {
        fn make_etag(bytes: &[u8]) -> String {
            let h = unkeyed_tag(bytes).to_bytes();
            let mut s = String::with_capacity(18);
            s.push('"');
            for b in &h[..8] {
                use std::fmt::Write;
                let _ = write!(&mut s, "{b:02x}");
            }
            s.push('"');
            s
        }

        fn push_version(&mut self, key: &str, bytes: Vec<u8>) -> StoredVersion {
            self.next_version = self.next_version.saturating_add(1);
            let ver = StoredVersion {
                key: key.to_owned(),
                version_id: format!("v{}", self.next_version),
                etag: Self::make_etag(&bytes),
                bytes,
            };
            self.objects
                .entry(key.to_owned())
                .or_default()
                .push(ver.clone());
            ver
        }

        fn latest(&self, key: &str) -> Option<&StoredVersion> {
            self.objects.get(key).and_then(|vs| vs.last())
        }
    }

    /// Deterministic versioned in-memory [`RemoteStore`] with rich fault injection (`T-C5`).
    #[derive(Debug, Clone, Default)]
    pub struct SimRemote {
        state: Arc<Mutex<State>>,
    }

    impl SimRemote {
        /// Creates an empty healthy simulated remote store.
        #[must_use]
        pub fn new() -> Self {
            Self::default()
        }

        fn lock(&self) -> Result<MutexGuard<'_, State>> {
            self.state
                .lock()
                .map_err(|_| Error::new(ErrorKind::Io, "SimRemote lock poisoned"))
        }

        /// Toggles simulated network/backend outage (all remote ops return `Unavailable`).
        ///
        /// # Errors
        ///
        /// Lock poison errors.
        pub fn set_offline(&self, offline: bool) -> Result<()> {
            self.lock()?.offline = offline;
            Ok(())
        }

        /// Enqueues one fault to fire on the next `put_object`.
        ///
        /// # Errors
        ///
        /// Lock poison errors.
        pub fn queue_put_fault(&self, fault: RemoteFault) -> Result<()> {
            self.lock()?.put_faults.push_back(fault);
            Ok(())
        }

        /// Enqueues one fault to fire on the next `get_range` or `get_object`.
        ///
        /// # Errors
        ///
        /// Lock poison errors.
        pub fn queue_get_fault(&self, fault: RemoteFault) -> Result<()> {
            self.lock()?.get_faults.push_back(fault);
            Ok(())
        }

        /// Enqueues one fault to fire on the next `head_object`.
        ///
        /// # Errors
        ///
        /// Lock poison errors.
        pub fn queue_head_fault(&self, fault: RemoteFault) -> Result<()> {
            self.lock()?.head_faults.push_back(fault);
            Ok(())
        }

        /// Applies `damage` to the latest stored version of `key` without changing its ETag, and
        /// returns whether it changed (`T-K1`).
        ///
        /// # Errors
        ///
        /// `NotFound` if key missing.
        pub fn inject(&self, key: &str, damage: &RawDamage) -> Result<bool> {
            let mut s = self.lock()?;
            let ver = s
                .objects
                .get_mut(key)
                .and_then(|v| v.last_mut())
                .ok_or_else(|| Error::new(ErrorKind::NotFound, "sim remote key missing"))?;
            Ok(damage.apply(&mut ver.bytes))
        }

        /// Flips bits inside the latest stored version of `key` (`T-K1`).
        ///
        /// # Errors
        ///
        /// `NotFound` if key missing; `InvalidArgument` if offset out of bounds.
        pub fn corrupt_current_byte(&self, key: &str, offset: usize, xor_mask: u8) -> Result<()> {
            let mut s = self.lock()?;
            let ver = s
                .objects
                .get_mut(key)
                .and_then(|v| v.last_mut())
                .ok_or_else(|| Error::new(ErrorKind::NotFound, "sim remote key missing"))?;
            let byte = ver
                .bytes
                .get_mut(offset)
                .ok_or_else(|| Error::new(ErrorKind::InvalidArgument, "offset out of range"))?;
            *byte ^= xor_mask;
            Ok(())
        }

        /// Truncates the latest stored version of `key` (`T-K1`).
        ///
        /// # Errors
        ///
        /// `NotFound` if key missing.
        pub fn truncate_current(&self, key: &str, new_len: usize) -> Result<()> {
            let mut s = self.lock()?;
            let ver = s
                .objects
                .get_mut(key)
                .and_then(|v| v.last_mut())
                .ok_or_else(|| Error::new(ErrorKind::NotFound, "sim remote key missing"))?;
            ver.bytes.truncate(new_len);
            Ok(())
        }

        /// Rolls back `key` so its active version becomes historical version `version_idx`
        /// (`TM-RP-02` simulation).
        ///
        /// # Errors
        ///
        /// `NotFound` if key or version index does not exist.
        pub fn rollback_to_version(&self, key: &str, version_idx: usize) -> Result<()> {
            let mut s = self.lock()?;
            let vs = s
                .objects
                .get_mut(key)
                .ok_or_else(|| Error::new(ErrorKind::NotFound, "sim remote key missing"))?;
            if version_idx >= vs.len() {
                return Err(Error::new(ErrorKind::NotFound, "version index missing"));
            }
            vs.truncate(version_idx + 1);
            Ok(())
        }

        /// Deletes `key` and all its versions outright (`T-K1`).
        ///
        /// # Errors
        ///
        /// Lock poison errors.
        pub fn delete_raw(&self, key: &str) -> Result<()> {
            self.lock()?.objects.remove(key);
            Ok(())
        }

        /// Returns every historical object version ever stored (for `sec_remote_ciphertext`).
        ///
        /// # Errors
        ///
        /// Lock poison errors.
        pub fn all_object_versions(&self) -> Result<Vec<StoredVersion>> {
            let s = self.lock()?;
            Ok(s.objects.values().flat_map(|v| v.iter().cloned()).collect())
        }
    }

    impl RemoteStore for SimRemote {
        fn caps(&self) -> RemoteCaps {
            RemoteCaps {
                ranged_reads: true,
                conditional_put: true,
                versioning: true,
            }
        }

        fn put_object(&self, key: &str, body: &[u8], opts: PutOpts) -> Result<PutReceipt> {
            let mut s = self.lock()?;
            if s.offline {
                return Err(Error::new(ErrorKind::Unavailable, "sim remote offline"));
            }
            if opts.if_not_exists && s.latest(key).is_some() {
                return Err(Error::new(
                    ErrorKind::AlreadyExists,
                    "sim remote object already exists",
                ));
            }
            if let Some(fault) = s.put_faults.pop_front() {
                match fault {
                    RemoteFault::Timeout => {
                        return Err(Error::new(ErrorKind::Unavailable, "sim remote put timeout"));
                    }
                    RemoteFault::ServerError5xx => {
                        return Err(Error::new(ErrorKind::Unavailable, "sim remote HTTP 503"));
                    }
                    RemoteFault::PartialUpload(prefix) => {
                        let keep = prefix.min(body.len());
                        s.push_version(key, body[..keep].to_vec());
                        return Err(Error::new(
                            ErrorKind::Unavailable,
                            "sim remote partial upload interrupted",
                        ));
                    }
                    RemoteFault::LostAck => {
                        s.push_version(key, body.to_vec());
                        return Err(Error::new(
                            ErrorKind::Unavailable,
                            "sim remote put succeeded but ack lost",
                        ));
                    }
                    RemoteFault::CorruptGetByte { .. } | RemoteFault::TruncateGet(_) => {}
                }
            }
            let ver = s.push_version(key, body.to_vec());
            Ok(PutReceipt {
                etag: ver.etag,
                version_id: Some(ver.version_id),
                size: body.len() as u64,
            })
        }

        fn get_range(&self, key: &str, start: u64, len: usize) -> Result<Vec<u8>> {
            let mut s = self.lock()?;
            if s.offline {
                return Err(Error::new(ErrorKind::Unavailable, "sim remote offline"));
            }
            let fault = s.get_faults.pop_front();
            match fault {
                Some(RemoteFault::Timeout) => {
                    return Err(Error::new(ErrorKind::Unavailable, "sim remote get timeout"));
                }
                Some(RemoteFault::ServerError5xx) => {
                    return Err(Error::new(ErrorKind::Unavailable, "sim remote HTTP 503"));
                }
                _ => {}
            }
            let ver = s
                .latest(key)
                .ok_or_else(|| Error::new(ErrorKind::NotFound, "sim remote object missing"))?;
            let off = usize::try_from(start)
                .map_err(|_| Error::new(ErrorKind::Corrupt, "range start overflows usize"))?;
            let end = off
                .checked_add(len)
                .ok_or_else(|| Error::new(ErrorKind::Corrupt, "range end overflows usize"))?;
            let mut out =
                ver.bytes.get(off..end).map(<[u8]>::to_vec).ok_or_else(|| {
                    Error::new(ErrorKind::Corrupt, "sim remote range out of bounds")
                })?;
            match fault {
                Some(RemoteFault::CorruptGetByte { offset, xor }) => {
                    if let Some(b) = out.get_mut(offset) {
                        *b ^= xor;
                    }
                }
                Some(RemoteFault::TruncateGet(keep)) => out.truncate(keep),
                _ => {}
            }
            Ok(out)
        }

        fn get_object(&self, key: &str) -> Result<Vec<u8>> {
            let mut s = self.lock()?;
            if s.offline {
                return Err(Error::new(ErrorKind::Unavailable, "sim remote offline"));
            }
            let fault = s.get_faults.pop_front();
            match fault {
                Some(RemoteFault::Timeout) => {
                    return Err(Error::new(ErrorKind::Unavailable, "sim remote get timeout"));
                }
                Some(RemoteFault::ServerError5xx) => {
                    return Err(Error::new(ErrorKind::Unavailable, "sim remote HTTP 503"));
                }
                _ => {}
            }
            let mut out = s
                .latest(key)
                .ok_or_else(|| Error::new(ErrorKind::NotFound, "sim remote object missing"))?
                .bytes
                .clone();
            match fault {
                Some(RemoteFault::CorruptGetByte { offset, xor }) => {
                    if let Some(b) = out.get_mut(offset) {
                        *b ^= xor;
                    }
                }
                Some(RemoteFault::TruncateGet(keep)) => out.truncate(keep),
                _ => {}
            }
            Ok(out)
        }

        fn head_object(&self, key: &str) -> Result<ObjectMeta> {
            let mut s = self.lock()?;
            if s.offline {
                return Err(Error::new(ErrorKind::Unavailable, "sim remote offline"));
            }
            if let Some(fault) = s.head_faults.pop_front() {
                match fault {
                    RemoteFault::Timeout => {
                        return Err(Error::new(
                            ErrorKind::Unavailable,
                            "sim remote head timeout",
                        ));
                    }
                    RemoteFault::ServerError5xx => {
                        return Err(Error::new(ErrorKind::Unavailable, "sim remote HTTP 503"));
                    }
                    _ => {}
                }
            }
            let ver = s
                .latest(key)
                .ok_or_else(|| Error::new(ErrorKind::NotFound, "sim remote object missing"))?;
            Ok(ObjectMeta {
                key: ver.key.clone(),
                size: ver.bytes.len() as u64,
                etag: ver.etag.clone(),
                version_id: Some(ver.version_id.clone()),
            })
        }

        fn delete_object(&self, key: &str) -> Result<()> {
            let mut s = self.lock()?;
            if s.offline {
                return Err(Error::new(ErrorKind::Unavailable, "sim remote offline"));
            }
            s.objects.remove(key);
            Ok(())
        }

        fn list_objects(
            &self,
            prefix: &str,
            after: Option<&str>,
            limit: usize,
        ) -> Result<Vec<ObjectMeta>> {
            let s = self.lock()?;
            if s.offline {
                return Err(Error::new(ErrorKind::Unavailable, "sim remote offline"));
            }
            let mut out = Vec::new();
            for (key, vs) in &s.objects {
                if !key.starts_with(prefix) {
                    continue;
                }
                if let Some(a) = after
                    && key.as_str() <= a
                {
                    continue;
                }
                if let Some(ver) = vs.last() {
                    out.push(ObjectMeta {
                        key: key.clone(),
                        size: ver.bytes.len() as u64,
                        etag: ver.etag.clone(),
                        version_id: Some(ver.version_id.clone()),
                    });
                    if out.len() >= limit {
                        break;
                    }
                }
            }
            Ok(out)
        }

        fn health(&self) -> RemoteHealth {
            self.state.lock().map_or(RemoteHealth::Unavailable, |s| {
                if s.offline {
                    RemoteHealth::Unavailable
                } else {
                    RemoteHealth::Healthy
                }
            })
        }
    }
}

#[cfg(any(test, feature = "test-util"))]
pub use sim::{RemoteFault, SimRemote, StoredVersion};

#[cfg(test)]
mod tests {
    use super::*;

    fn valid_cfg(endpoint: &str, allow_http: bool) -> S3Config {
        S3Config {
            endpoint: endpoint.to_owned(),
            bucket: "nerofs-test".to_owned(),
            region: "us-east-1".to_owned(),
            prefix: "prod/ds1".to_owned(),
            access_key_id: RemoteSecret::new("AKIA_SUPER_SECRET"),
            secret_access_key: RemoteSecret::new("SECRET_KEY_VALUE_999"),
            session_token: Some(RemoteSecret::new("SESSION_TOKEN_VALUE")),
            allow_insecure_http_lab: allow_http,
            force_path_style: true,
            request_timeout: Duration::from_secs(10),
            ca_pem: None,
        }
    }

    #[test]
    fn s3_config_enforces_tls_and_redacts_secrets() {
        // Plain http refused without lab flag (TM-CX-02).
        assert_eq!(
            valid_cfg("http://127.0.0.1:9000", false)
                .validate()
                .unwrap_err()
                .kind(),
            ErrorKind::InvalidConfig
        );
        // Plain http allowed with explicit lab opt-in.
        assert!(valid_cfg("http://127.0.0.1:9000", true).validate().is_ok());
        // https allowed without lab opt-in.
        let cfg = valid_cfg("https://s3.example.com", false);
        assert!(cfg.validate().is_ok());

        // Redaction check (TM-CR-05).
        let dbg = format!("{cfg:?}");
        assert!(!dbg.contains("AKIA_SUPER_SECRET"));
        assert!(!dbg.contains("SECRET_KEY_VALUE_999"));
        assert!(!dbg.contains("SESSION_TOKEN_VALUE"));
        assert!(dbg.contains("[REDACTED]"));

        // Prefix traversal refused.
        let mut bad_prefix = valid_cfg("https://s3.example.com", false);
        bad_prefix.prefix = "a/../b".to_owned();
        assert_eq!(
            bad_prefix.validate().unwrap_err().kind(),
            ErrorKind::InvalidConfig
        );
    }

    #[test]
    fn sim_remote_faults_versioning_and_rollback() {
        let r = SimRemote::new();
        r.queue_put_fault(RemoteFault::LostAck).unwrap();
        assert_eq!(
            r.put_object(
                "k1",
                b"hello",
                PutOpts {
                    if_not_exists: true
                }
            )
            .unwrap_err()
            .kind(),
            ErrorKind::Unavailable
        );
        // Retry sees AlreadyExists because LostAck stored the full object.
        assert_eq!(
            r.put_object(
                "k1",
                b"hello",
                PutOpts {
                    if_not_exists: true
                }
            )
            .unwrap_err()
            .kind(),
            ErrorKind::AlreadyExists
        );
        assert_eq!(r.get_range("k1", 1, 3).unwrap(), b"ell");
        assert_eq!(r.head_object("k1").unwrap().size, 5);

        // Overwrite creates v2; rollback reverts to v1.
        r.put_object("k1", b"world!", PutOpts::default()).unwrap();
        assert_eq!(r.get_object("k1").unwrap(), b"world!");
        assert_eq!(r.all_object_versions().unwrap().len(), 2);
        r.rollback_to_version("k1", 0).unwrap();
        assert_eq!(r.get_object("k1").unwrap(), b"hello");

        // Offline mode refuses requests with Unavailable.
        r.set_offline(true).unwrap();
        assert_eq!(r.health(), RemoteHealth::Unavailable);
        assert_eq!(
            r.get_object("k1").unwrap_err().kind(),
            ErrorKind::Unavailable
        );
    }
}
