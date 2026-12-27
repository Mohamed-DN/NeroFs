// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Mohamed-DN and NeroFS contributors
// Additional permission under AGPL-3.0 section 7: NeroFS Plugin Exception 1.0 (LICENSE-EXCEPTION.md)

//! The certificates of the `nfs` listeners with a `tls` table. Only TLS 1.3, no early data, no resumption.
//!
//! The files are looked at again before a handshake, at most every [`LOOK_AGAIN`]: a renewed certificate
//! needs no restart. New files that cannot be used are logged and the old ones stay.

use std::os::unix::fs::MetadataExt;
use std::path::Path;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;

use nerofs_core::config::ListenerTls;
use nerofs_core::{Error, ErrorKind, Result};
use rustls::pki_types::pem::PemObject;
use rustls::pki_types::{CertificateDer, PrivateKeyDer};
use rustls::server::WebPkiClientVerifier;
use rustls::{RootCertStore, ServerConfig};
use tokio::time::Instant;

use crate::storage::{read_ca, read_secret_file};

/// How long the files count as unchanged.
const LOOK_AGAIN: Duration = Duration::from_secs(30);
/// A disk that hangs does not hold a handshake for longer: it goes on with what was read before.
const LOOK_LIMIT: Duration = Duration::from_secs(2);

/// What tells one version of the files from another: of each file device, inode, size and change time.
type Stamp = Vec<(u64, u64, u64, i64, i64)>;

fn stamp(tls: &ListenerTls) -> std::io::Result<Stamp> {
    [
        Some(&tls.cert_file),
        Some(&tls.key_file),
        tls.client_ca_file.as_ref(),
    ]
    .into_iter()
    .flatten()
    .map(|path| {
        let m = std::fs::metadata(path)?;
        Ok((m.dev(), m.ino(), m.size(), m.ctime(), m.ctime_nsec()))
    })
    .collect()
}

fn invalid(path: &Path, why: impl std::fmt::Display) -> Error {
    Error::new(
        ErrorKind::InvalidConfig,
        format!("{}: {why}", path.display()),
    )
}

fn certificates(path: &Path) -> Result<Vec<CertificateDer<'static>>> {
    let chain = CertificateDer::pem_slice_iter(&read_ca(path)?)
        .collect::<std::result::Result<Vec<_>, _>>()
        .map_err(|e| invalid(path, format!("not a PEM file: {e}")))?;
    if chain.is_empty() {
        return Err(invalid(path, "there is no certificate in the file"));
    }
    Ok(chain)
}

/// Reads the files of `tls` and checks that they belong together.
///
/// # Errors
///
/// `InvalidConfig` or `Io`, with the file.
pub(crate) fn load(tls: &ListenerTls) -> Result<Arc<ServerConfig>> {
    let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
    let chain = certificates(&tls.cert_file)?;
    let key = PrivateKeyDer::from_pem_slice(read_secret_file(&tls.key_file)?.as_bytes())
        .map_err(|e| invalid(&tls.key_file, format!("no private key in PEM form: {e}")))?;
    let builder = ServerConfig::builder_with_provider(Arc::clone(&provider))
        .with_protocol_versions(&[&rustls::version::TLS13])
        .map_err(|e| Error::new(ErrorKind::Unsupported, format!("TLS 1.3: {e}")))?;
    let builder = match &tls.client_ca_file {
        None => builder.with_no_client_auth(),
        Some(path) => {
            let mut roots = RootCertStore::empty();
            for ca in certificates(path)? {
                roots.add(ca).map_err(|e| invalid(path, e))?;
            }
            let verifier = WebPkiClientVerifier::builder_with_provider(Arc::new(roots), provider)
                .build()
                .map_err(|e| invalid(path, e))?;
            builder.with_client_cert_verifier(verifier)
        }
    };
    let mut config = builder.with_single_cert(chain, key).map_err(|e| {
        invalid(
            &tls.cert_file,
            format!("cannot be used with {}: {e}", tls.key_file.display()),
        )
    })?;
    config.alpn_protocols = vec![nerofs_nfs::starttls::ALPN.to_vec()];
    // Every connection shows its certificate again.
    config.send_tls13_tickets = 0;
    config.session_storage = Arc::new(rustls::server::NoServerSessionStorage {});
    Ok(Arc::new(config))
}

#[derive(Debug)]
struct Loaded {
    config: Arc<ServerConfig>,
    stamp: Stamp,
    looked: Instant,
}

/// The TLS side of one listener.
#[derive(Debug)]
pub(crate) struct Certificates {
    tls: ListenerTls,
    now: Mutex<Loaded>,
    /// Somebody is looking at the files. On a disk that hangs that can last, and must not hold more than one thread.
    looking: AtomicBool,
}

/// Ends a look, however it ends.
struct Looking(Arc<Certificates>);

impl Drop for Looking {
    fn drop(&mut self) {
        self.0.looking.store(false, Ordering::Release);
    }
}

impl Certificates {
    /// # Errors
    ///
    /// As [`load`].
    pub(crate) fn open(tls: &ListenerTls) -> Result<Self> {
        // The stamp first: a change in between is seen at the next look.
        let stamp = stamp(tls).map_err(|e| {
            Error::new(
                ErrorKind::Io,
                format!(
                    "cannot inspect the TLS files at {}: {e}",
                    tls.cert_file.display()
                ),
            )
        })?;
        Ok(Self {
            now: Mutex::new(Loaded {
                config: load(tls)?,
                stamp,
                looked: Instant::now(),
            }),
            tls: tls.clone(),
            looking: AtomicBool::new(false),
        })
    }

    pub(crate) fn required(&self) -> bool {
        self.tls.required
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, Loaded> {
        self.now.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Reads the files again if they changed.
    fn look(&self) {
        let new = match stamp(&self.tls) {
            Ok(new) if new == self.lock().stamp => return,
            Ok(new) => new,
            Err(e) => {
                tracing::warn!(error = %e, file = %self.tls.cert_file.display(), "the TLS files cannot be looked at; the certificate read before stays in use");
                return;
            }
        };
        match load(&self.tls) {
            Ok(config) => {
                let mut now = self.lock();
                now.config = config;
                now.stamp = new;
                drop(now);
                tracing::info!(file = %self.tls.cert_file.display(), "new TLS certificate in use for new connections");
            }
            // The stamp stays, so the next look tries again: perhaps only one of two files is there yet.
            Err(e) => {
                tracing::warn!(error = %e, "the changed TLS files cannot be used; the certificate read before stays in use");
            }
        }
    }

    /// What the next handshake uses.
    pub(crate) async fn current(self: Arc<Self>) -> Arc<ServerConfig> {
        let due = {
            let mut now = self.lock();
            let due = now.looked.elapsed() >= LOOK_AGAIN;
            if due {
                // One connection looks, the others go on.
                now.looked = Instant::now();
            }
            due
        };
        if due && !self.looking.swap(true, Ordering::AcqRel) {
            let looking = Looking(Arc::clone(&self));
            let look = tokio::task::spawn_blocking(move || looking.0.look());
            let _ = tokio::time::timeout(LOOK_LIMIT, look).await;
        }
        Arc::clone(&self.lock().config)
    }
}

#[cfg(test)]
mod tests {
    use std::os::unix::fs::PermissionsExt;

    use rcgen::{CertificateParams, KeyPair};

    use super::*;

    fn write(path: &Path, content: &str) {
        std::fs::write(path, content).unwrap();
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600)).unwrap();
    }

    /// The certificates in `dir`, and a function that writes new ones there: the certificate, the key or both.
    fn opened(dir: &Path) -> (Certificates, impl Fn(bool, bool)) {
        std::fs::set_permissions(dir, std::fs::Permissions::from_mode(0o700)).unwrap();
        let (cert, key) = (dir.join("c.pem"), dir.join("k.pem"));
        let text = format!(
            "config_version = 2\n[[zone]]\nname = \"lan\"\ntrusted = true\ncidrs = [\"127.0.0.1/32\"]\n\
             [[listener]]\nname = \"nfs\"\nprotocol = \"nfs\"\naddress = \"127.0.0.1\"\nport = 0\nzones = [\"lan\"]\n\
             [listener.tls]\ncert_file = {cert:?}\nkey_file = {key:?}\n"
        );
        let k = std::cell::RefCell::new(KeyPair::generate().unwrap());
        let renew = move |with_cert: bool, with_key: bool| {
            if with_cert {
                k.replace(KeyPair::generate().unwrap());
                let c = CertificateParams::new(vec!["nas.test".to_owned()]).unwrap();
                write(&cert, &c.self_signed(&*k.borrow()).unwrap().pem());
            }
            if with_key {
                write(&key, &k.borrow().serialize_pem());
            }
        };
        renew(true, true);
        let config = nerofs_core::config::Config::from_toml_str(&text).unwrap();
        let open = Certificates::open(config.listeners[0].tls.as_ref().unwrap()).unwrap();
        (open, renew)
    }

    #[test]
    fn a_renewed_certificate_is_used_once_both_files_fit() {
        let dir = tempfile::tempdir().unwrap();
        let (open, renew) = opened(dir.path());
        let now = || {
            open.look();
            Arc::clone(&open.lock().config)
        };
        let old = now();
        assert!(
            Arc::ptr_eq(&old, &now()),
            "unchanged files are not read again"
        );
        renew(true, false);
        assert!(Arc::ptr_eq(&old, &now()), "the key is still the old one");
        renew(false, true);
        assert!(!Arc::ptr_eq(&old, &now()));
        std::fs::remove_file(dir.path().join("c.pem")).unwrap();
        now();
        assert_eq!(
            open.lock().config.alpn_protocols,
            [nerofs_nfs::starttls::ALPN]
        );
    }

    /// A look that hangs holds one thread, not another one every 30 seconds until none is left for the files.
    #[tokio::test]
    async fn there_is_one_look_at_a_time() {
        let dir = tempfile::tempdir().unwrap();
        let (open, renew) = opened(dir.path());
        let open = Arc::new(open);
        let due = || open.lock().looked = Instant::now().checked_sub(LOOK_AGAIN).unwrap();
        let old = Arc::clone(&open).current().await;
        renew(true, true);
        assert!(!open.looking.swap(true, Ordering::AcqRel));
        let hangs = Looking(Arc::clone(&open));
        due();
        assert!(Arc::ptr_eq(&old, &Arc::clone(&open).current().await));
        drop(hangs);
        due();
        assert!(!Arc::ptr_eq(&old, &Arc::clone(&open).current().await));
        assert!(
            !open.looking.load(Ordering::Acquire),
            "the next one can begin"
        );
    }
}
