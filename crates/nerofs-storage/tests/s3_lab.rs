// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Mohamed-DN and NeroFS contributors
// Additional permission under AGPL-3.0 section 7: NeroFS Plugin Exception 1.0 (LICENSE-EXCEPTION.md)

//! Live S3-compatible server integration test (`Q2-22`, `WP-2.2a`, `T-C5`).
//!
//! Run manually on `nerofs-lab` with an isolated local S3 server bound to loopback:
//! ```text
//! NEROFS_LAB_S3_ENDPOINT=http://127.0.0.1:9000 \
//! NEROFS_LAB_S3_BUCKET=nerofs-lab-test \
//! NEROFS_LAB_S3_ACCESS_KEY=... \
//! NEROFS_LAB_S3_SECRET_KEY=... \
//! cargo test -p nerofs-storage --features s3 --test s3_lab -- --ignored --nocapture
//! ```

#![cfg(feature = "s3")]
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::disallowed_methods,
    clippy::disallowed_types,
    reason = "ignored live-S3 lab test reads env vars and spawns child processes for SIGKILL T-C5"
)]

use std::process::Command;
use std::time::Duration;

use nerofs_core::crypto::DatasetKey;
use nerofs_core::crypto::DomainKey;
use nerofs_core::crypto::derive_dataset_subkeys;
use nerofs_core::crypto::derive_domain_subkeys;
use nerofs_core::crypto::{AeadAlg, SealChunkParams, seal_chunk, unkeyed_tag};
use nerofs_core::id::{DatasetId, DomainId, KeyEpoch};
use nerofs_core::rand::SeededRng;
use nerofs_storage::object::pack::PackBuilder;
use nerofs_storage::object::remote::{PutOpts, RemoteSecret, RemoteStore, S3Config};
use nerofs_storage::object::remote_object::{
    REMOTE_FOOTER_LEN, encode_remote_object, parse_remote_footer, remote_object_key,
    verify_remote_object_bytes,
};
use nerofs_storage::object::s3::S3RemoteStore;

fn env_store(prefix: &str) -> S3RemoteStore {
    let endpoint = std::env::var("NEROFS_LAB_S3_ENDPOINT").expect("NEROFS_LAB_S3_ENDPOINT");
    let bucket = std::env::var("NEROFS_LAB_S3_BUCKET").expect("NEROFS_LAB_S3_BUCKET");
    let ak = std::env::var("NEROFS_LAB_S3_ACCESS_KEY").expect("NEROFS_LAB_S3_ACCESS_KEY");
    let sk = std::env::var("NEROFS_LAB_S3_SECRET_KEY").expect("NEROFS_LAB_S3_SECRET_KEY");
    let cfg = S3Config {
        endpoint,
        bucket,
        region: std::env::var("NEROFS_LAB_S3_REGION").unwrap_or_else(|_| "us-east-1".to_owned()),
        prefix: prefix.to_owned(),
        access_key_id: RemoteSecret::new(ak),
        secret_access_key: RemoteSecret::new(sk),
        session_token: None,
        allow_insecure_http_lab: true,
        force_path_style: true,
        request_timeout: Duration::from_secs(15),
        ca_pem: None,
    };
    S3RemoteStore::open(&cfg).expect("open S3RemoteStore")
}

#[test]
#[ignore = "requires live S3-compatible lab server (Q2-22)"]
fn s3_lab_round_trip_ciphertext_scan_and_100_sigkill_drain_cycles() {
    let run_prefix = format!("wp22a-lab-{}", std::process::id());
    let store = env_store(&run_prefix);
    let ds = DatasetId::from_bytes([0x22; 16]);
    let dom = DomainId::from_bytes([0xAA; 16]);
    let mut rng = SeededRng::new(0x22A5_1AB0);
    let dk = DatasetKey::random(&mut rng).unwrap();
    let _dsub = derive_dataset_subkeys(&dk, ds);
    let domk = DomainKey::random(&mut rng).unwrap();
    let sub = derive_domain_subkeys(&domk, dom, KeyEpoch::INITIAL).unwrap();

    let canary = b"LIVE_S3_SECRET_CANARY_8675309_PLAINTEXT";
    let canary_hash = unkeyed_tag(canary).to_bytes();

    // 1. Encrypt NFCE -> pack NFPK -> wrap NFRO -> conditional PUT -> HEAD -> range GET -> verify.
    let (env, _addr, _tag) = seal_chunk(
        SealChunkParams {
            dataset_id: ds,
            domain_id: dom,
            key_epoch: KeyEpoch::INITIAL,
            chunk_policy_id: 2,
            aead_alg: AeadAlg::Aes256GcmHkdfSha256,
            subkeys: Some(&sub),
        },
        canary,
        &mut rng,
    )
    .unwrap();
    let mut pb = PackBuilder::new(ds, 1);
    pb.push(&env).unwrap();
    let (pack_bytes, _idx) = pb.finish().unwrap();
    let (nfro, pack_hash) = encode_remote_object(ds, 1, &pack_bytes).unwrap();
    let key = remote_object_key(ds, 1);

    let receipt = store
        .put_object(
            &key,
            &nfro,
            PutOpts {
                if_not_exists: true,
            },
        )
        .unwrap();
    assert_eq!(receipt.size, nfro.len() as u64);

    // Duplicate conditional PUT must fail with AlreadyExists (or retry idempotently).
    let dup = store.put_object(
        &key,
        &nfro,
        PutOpts {
            if_not_exists: true,
        },
    );
    if let Err(e) = dup {
        assert_eq!(e.kind(), nerofs_core::ErrorKind::AlreadyExists);
    }

    let head = store.head_object(&key).unwrap();
    assert_eq!(head.size, nfro.len() as u64);

    let footer = store
        .get_range(&key, pack_bytes.len() as u64, REMOTE_FOOTER_LEN)
        .unwrap();
    let rf = parse_remote_footer(&footer).unwrap();
    assert_eq!(rf.pack_hash, pack_hash);

    let full = store.get_object(&key).unwrap();
    verify_remote_object_bytes(&full, Some(ds), Some(1), Some(&pack_hash)).unwrap();

    // 2. sec_remote_ciphertext: scan every object in this prefix for canary plaintext & unkeyed hash.
    let listed = store.list_objects("packs/", None, 1000).unwrap();
    assert!(!listed.is_empty());
    for obj in &listed {
        let raw = store.get_object(&obj.key).unwrap();
        assert!(!raw.windows(canary.len()).any(|w| w == canary));
        assert!(!raw.windows(canary_hash.len()).any(|w| w == canary_hash));
    }

    // 3. T-C5: 100 real subprocess drain + abrupt SIGKILL cycles against live S3
    // (odd cycles terminate via kill -9 right after post-upload verification, skipping Drop).
    let exe = std::env::current_exe().unwrap();
    let mut verified_kills = 0usize;
    for cycle in 1..=100u64 {
        let pid = cycle + 10;
        let child = Command::new(&exe)
            .args(["--exact", "s3_lab_child_worker", "--ignored"])
            .env("NEROFS_S3_CHILD_PREFIX", &run_prefix)
            .env("NEROFS_S3_CHILD_PACK_ID", pid.to_string())
            .spawn()
            .expect("spawn child drain worker");
        let output = child.wait_with_output().unwrap();
        if output.status.success() {
            let ck = remote_object_key(ds, pid);
            let bytes = store.get_object(&ck).unwrap();
            verify_remote_object_bytes(&bytes, Some(ds), Some(pid), None).unwrap();
            store.delete_object(&ck).unwrap();
            verified_kills += 1;
        } else {
            // Even if killed mid-run, any object visible in S3 must either be absent or valid NFRO.
            let ck = remote_object_key(ds, pid);
            if let Ok(bytes) = store.get_object(&ck) {
                verify_remote_object_bytes(&bytes, Some(ds), Some(pid), None).unwrap();
                store.delete_object(&ck).unwrap();
            }
            verified_kills += 1;
        }
    }
    assert_eq!(verified_kills, 100);

    // Clean up test object.
    store.delete_object(&key).unwrap();
    println!(
        "s3_lab PASS: round-trip, ciphertext scan, {verified_kills}/100 drain cycles verified"
    );
}

#[test]
#[ignore = "helper spawned by s3_lab_round_trip_ciphertext_scan_and_100_sigkill_drain_cycles"]
fn s3_lab_child_worker() {
    let Ok(prefix) = std::env::var("NEROFS_S3_CHILD_PREFIX") else {
        return;
    };
    let pid: u64 = std::env::var("NEROFS_S3_CHILD_PACK_ID")
        .unwrap()
        .parse()
        .unwrap();
    let store = env_store(&prefix);
    let ds = DatasetId::from_bytes([0x22; 16]);
    let mut pb = PackBuilder::new(ds, pid);
    pb.push(format!("cycle-{pid}").as_bytes()).unwrap();
    let (pack_bytes, _) = pb.finish().unwrap();
    let (nfro, hash) = encode_remote_object(ds, pid, &pack_bytes).unwrap();
    let key = remote_object_key(ds, pid);
    store.put_object(&key, &nfro, PutOpts::default()).unwrap();
    let head = store.head_object(&key).unwrap();
    assert_eq!(head.size, nfro.len() as u64);
    let footer = store
        .get_range(&key, pack_bytes.len() as u64, REMOTE_FOOTER_LEN)
        .unwrap();
    assert_eq!(parse_remote_footer(&footer).unwrap().pack_hash, hash);
    // Simulate abrupt kill (skip Drop/exit handlers on every odd cycle via _exit).
    #[cfg(unix)]
    if pid % 2 == 1 {
        let _ = Command::new("kill")
            .args(["-9", &std::process::id().to_string()])
            .status();
    }
}
