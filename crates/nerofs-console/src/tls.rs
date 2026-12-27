// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Mohamed-DN and NeroFS contributors
// Additional permission under AGPL-3.0 section 7: NeroFS Plugin Exception 1.0 (LICENSE-EXCEPTION.md)

//! The certificate: the one of the configuration, or one that this page makes for itself. Only TLS 1.3.

use std::io;
use std::path::Path;
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use rcgen::{CertificateParams, DnType, KeyPair};
use rustls::ServerConfig;
use rustls::pki_types::pem::PemObject;
use rustls::pki_types::{CertificateDer, PrivateKeyDer};
use serde::{Deserialize, Serialize};

use crate::config::Config;
use crate::names;
use crate::secret::fingerprint;
use crate::store;

/// How long a certificate of ours is valid. Browsers of Apple refuse more than 825 days.
const VALID: Duration = Duration::from_secs(800 * 86_400);
/// It is made anew this long before its end, at a start of the page.
const RENEW: Duration = Duration::from_secs(60 * 86_400);

/// The certificate that this page made, with what it was made for. Key and certificate stand in one file,
/// so that a power cut cannot leave two that do not belong together.
#[derive(Serialize, Deserialize)]
struct Own {
    hosts: Vec<String>,
    until: u64,
    certificate: String,
    key: String,
}

fn other(e: impl std::fmt::Display) -> io::Error {
    io::Error::other(e.to_string())
}

fn make(hosts: &[String], now: SystemTime) -> io::Result<Own> {
    let until = now + VALID;
    let mut params = CertificateParams::new(hosts.to_vec()).map_err(other)?;
    // Clocks at home are sometimes behind.
    params.not_before = (now - Duration::from_secs(86_400)).into();
    params.not_after = until.into();
    params
        .distinguished_name
        .push(DnType::CommonName, names::FILES);
    let key = KeyPair::generate().map_err(other)?;
    let certificate = params.self_signed(&key).map_err(other)?;
    Ok(Own {
        hosts: hosts.to_vec(),
        until: until.duration_since(UNIX_EPOCH).map_err(other)?.as_secs(),
        certificate: certificate.pem(),
        key: key.serialize_pem(),
    })
}

/// The certificate in `dir`, or a new one if there is none, the names changed or it ends soon.
fn own(dir: &Path, hosts: &[String], now: SystemTime) -> io::Result<Own> {
    let file = dir.join("certificate.json");
    let soon = (now + RENEW)
        .duration_since(UNIX_EPOCH)
        .map_err(other)?
        .as_secs();
    if let Some(own) = store::read::<Own>(&file)?.filter(|o| o.hosts == hosts && o.until > soon) {
        return Ok(own);
    }
    let own = make(hosts, now)?;
    store::replace(&file, &own)?;
    Ok(own)
}

/// Certificates and key for `config`.
fn load(config: &Config) -> io::Result<(Vec<CertificateDer<'static>>, PrivateKeyDer<'static>)> {
    let (certificate, key) = match &config.tls {
        Some((c, k)) => (std::fs::read(c)?, std::fs::read(k)?),
        None => {
            let own = own(&config.state_dir, &config.hosts, SystemTime::now())?;
            (own.certificate.into_bytes(), own.key.into_bytes())
        }
    };
    let chain = CertificateDer::pem_slice_iter(&certificate)
        .collect::<Result<Vec<_>, _>>()
        .map_err(other)?;
    Ok((chain, PrivateKeyDer::from_pem_slice(&key).map_err(other)?))
}

/// What the listener needs.
///
/// # Errors
///
/// If the certificate or the key cannot be read, made or used.
pub fn server_config(config: &Config) -> io::Result<Arc<ServerConfig>> {
    let (chain, key) = load(config)?;
    let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
    let mut tls = ServerConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&rustls::version::TLS13])
        .map_err(other)?
        .with_no_client_auth()
        .with_single_cert(chain, key)
        .map_err(other)?;
    tls.alpn_protocols = vec![b"http/1.1".to_vec()];
    Ok(Arc::new(tls))
}

/// The SHA-256 of the certificate as browsers show it, to compare at the first visit. A configured one is read
/// from its file, so after a change it is right once the page was restarted.
///
/// # Errors
///
/// If there is none yet, or the page still runs with the one for other names.
pub fn certificate_fingerprint(config: &Config) -> io::Result<String> {
    // Only looks: a new one would not be the one that browsers get from the running page.
    let certificate = match &config.tls {
        Some((c, _)) => std::fs::read(c)?,
        None => {
            let own = store::read::<Own>(&config.state_dir.join("certificate.json"))?;
            let own = own.ok_or_else(|| {
                other("there is no certificate yet: start nerofs-console first, it makes one")
            })?;
            if own.hosts != config.hosts {
                return Err(other(
                    "`hosts` changed: restart nerofs-console first, it makes a certificate for the new names",
                ));
            }
            own.certificate.into_bytes()
        }
    };
    let mut chain = CertificateDer::pem_slice_iter(&certificate);
    let first = chain
        .next()
        .transpose()
        .map_err(other)?
        .ok_or_else(|| other("there is no certificate in the file"))?;
    let hex = fingerprint(&first).to_uppercase();
    let pairs: Vec<String> = hex
        .as_bytes()
        .chunks(2)
        .map(|p| String::from_utf8_lossy(p).into_owned())
        .collect();
    Ok(pairs.join(":"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_certificate_is_kept_until_its_names_change_or_it_ends() {
        let dir = tempfile::tempdir().unwrap();
        let now = SystemTime::now();
        let hosts = |h: &[&str]| h.iter().map(|h| (*h).to_owned()).collect::<Vec<_>>();
        let (a, b) = (
            hosts(&["nero.local", "192.168.1.10"]),
            hosts(&["nero.local"]),
        );
        let first = own(dir.path(), &a, now).unwrap().certificate;
        assert_eq!(
            own(dir.path(), &a, now + Duration::from_secs(700 * 86_400))
                .unwrap()
                .certificate,
            first
        );
        assert_ne!(
            own(dir.path(), &a, now + Duration::from_secs(750 * 86_400))
                .unwrap()
                .certificate,
            first
        );
        let other = own(dir.path(), &b, now).unwrap().certificate;
        assert_ne!(other, first);
        assert_eq!(own(dir.path(), &b, now).unwrap().certificate, other);
    }

    #[test]
    fn the_fingerprint_is_that_of_the_running_page_or_none() {
        let dir = tempfile::tempdir().unwrap();
        let config = |host: &str| {
            Config::parse(&format!(
                "listen = \"127.0.0.1:0\"\nhosts = [{host:?}]\nnetworks = [\"127.0.0.0/8\"]\ntime_zone = \"UTC\"\nstate_dir = {:?}\n",
                dir.path()
            ))
            .unwrap()
        };
        assert!(certificate_fingerprint(&config("a.local")).is_err());
        assert!(!dir.path().join("certificate.json").exists());
        server_config(&config("a.local")).unwrap();
        let shown = certificate_fingerprint(&config("a.local")).unwrap();
        assert_eq!(shown.len(), 32 * 3 - 1);
        assert!(certificate_fingerprint(&config("b.local")).is_err());
        assert_eq!(certificate_fingerprint(&config("a.local")).unwrap(), shown);
    }
}
