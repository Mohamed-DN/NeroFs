// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Mohamed-DN and NeroFS contributors
// Additional permission under AGPL-3.0 section 7: NeroFS Plugin Exception 1.0 (LICENSE-EXCEPTION.md)

//! Live S3-compatible server integration test (`Q2-22`, `WP-2.2a`, `T-C5`).
//!
//! CI runs both tests against a RustFS container (`.github/workflows/ci.yml`, job `s3`). By hand,
//! with an isolated S3 server bound to loopback and an existing bucket:
//! ```text
//! NEROFS_LAB_S3_ENDPOINT=http://127.0.0.1:9000 \
//! NEROFS_LAB_S3_BUCKET=nerofs-lab-test \
//! NEROFS_LAB_S3_ACCESS_KEY=... \
//! NEROFS_LAB_S3_SECRET_KEY=... \
//! cargo test -p nerofs-storage --features s3 --test s3_lab -- --ignored --nocapture \
//!   --skip s3_lab_child_uploader
//! ```
//! `NEROFS_LAB_S3_KILLS` sets the number of uploads cut by `SIGKILL` (default 100).

#![cfg(all(unix, feature = "s3"))]
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::disallowed_methods,
    clippy::disallowed_types,
    reason = "ignored live-S3 lab test reads env vars and kills child processes (T-C5)"
)]

use std::io::{BufRead, BufReader, Write};
use std::os::unix::process::ExitStatusExt;
use std::process::{Command, Stdio};
use std::sync::mpsc;
use std::time::{Duration, Instant};

use nerofs_core::ErrorKind;
use nerofs_core::crypto::DatasetKey;
use nerofs_core::crypto::DomainKey;
use nerofs_core::crypto::derive_dataset_subkeys;
use nerofs_core::crypto::derive_domain_subkeys;
use nerofs_core::crypto::{AeadAlg, SealChunkParams, seal_chunk, unkeyed_tag};
use nerofs_core::id::{DatasetId, DomainId, KeyEpoch};
use nerofs_core::rand::{Rng, SeededRng};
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
fn s3_lab_round_trip_and_ciphertext_scan() {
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

    // A second conditional PUT must be refused, and must leave the first object alone (checked by
    // the full read below).
    let dup = store.put_object(
        &key,
        b"a different object under the same key",
        PutOpts {
            if_not_exists: true,
        },
    );
    assert_eq!(
        dup.expect_err("a duplicate conditional PUT must be refused")
            .kind(),
        ErrorKind::AlreadyExists
    );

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

    store.delete_object(&key).unwrap();
    println!("s3_lab PASS: round trip, conditional PUT, ciphertext scan");
}

const KILL_DS: DatasetId = DatasetId::from_bytes([0x23; 16]);

/// The remote object for `pack_id`: about 8 MiB, so that an upload takes long enough to be cut,
/// and the same bytes on every call, so that the parent knows what the child was uploading.
fn upload_body(pack_id: u64) -> Vec<u8> {
    let mut rng = SeededRng::new(0x22A5_0000 + pack_id);
    let mut pb = PackBuilder::new(KILL_DS, pack_id);
    for _ in 0..8 {
        let mut chunk = vec![0u8; 1 << 20];
        rng.fill_bytes(&mut chunk).unwrap();
        pb.push(&chunk).unwrap();
    }
    let (pack, _) = pb.finish().unwrap();
    encode_remote_object(KILL_DS, pack_id, &pack).unwrap().0
}

/// `T-C5` against a live server: `SIGKILL` while an upload is on the wire. The child uploads one
/// pack after another and reports `PUT <id>` before and `ACK <id>` after each. The parent kills it
/// at a random moment of an upload; the kill counts only if that upload was never acknowledged.
/// After every kill, each acknowledged object must be intact, and the interrupted one must be
/// either absent or complete. The retry of the interrupted upload must then leave it complete.
#[test]
#[ignore = "requires live S3-compatible lab server (Q2-22)"]
fn s3_lab_sigkill_during_upload() {
    let kills: usize = std::env::var("NEROFS_LAB_S3_KILLS")
        .map_or(100, |v| v.parse().expect("NEROFS_LAB_S3_KILLS"));
    let prefix = format!("wp22a-kill-{}", std::process::id());
    let store = env_store(&prefix);
    let create = PutOpts {
        if_not_exists: true,
    };
    let mut rng = SeededRng::new(0x22A5_C111);

    // How long one upload takes here: the kill delay is drawn from this window.
    let (key, body) = (remote_object_key(KILL_DS, 1), upload_body(1));
    let started = Instant::now();
    store.put_object(&key, &body, create).unwrap();
    let window = u64::try_from(started.elapsed().as_micros())
        .unwrap()
        .max(1_000);
    store.delete_object(&key).unwrap();

    let (mut cut, mut outside, mut absent, mut complete, mut acked_total) = (0, 0, 0, 0, 0usize);
    let mut next_id = 2u64;
    while cut < kills {
        assert!(
            outside < 20 * kills + 100,
            "only {cut} kills landed in an upload, {outside} outside"
        );
        let mut child = Command::new(std::env::current_exe().unwrap())
            .args([
                "--exact",
                "s3_lab_child_uploader",
                "--ignored",
                "--nocapture",
            ])
            .env("NEROFS_S3_CHILD_PREFIX", &prefix)
            .env("NEROFS_S3_CHILD_FIRST_ID", next_id.to_string())
            .stdout(Stdio::piped())
            .spawn()
            .expect("spawn the uploading child");
        let stdout = BufReader::new(child.stdout.take().unwrap());
        let (tx, rx) = mpsc::channel();
        let reader = std::thread::spawn(move || {
            for line in stdout.lines().map_while(Result::ok) {
                if tx.send(line).is_err() {
                    break;
                }
            }
        });
        let (mut in_flight, mut acked) = (None, Vec::new());
        let mut note = |line: &str| {
            if let Some(id) = line.strip_prefix("PUT ") {
                in_flight = Some(id.parse::<u64>().unwrap());
            } else if let Some(id) = line.strip_prefix("ACK ") {
                acked.push(id.parse::<u64>().unwrap());
                in_flight = None;
            }
        };
        // Let zero to two uploads finish, then cut the next one.
        let mut let_pass = rng.next_u64().unwrap() % 3;
        loop {
            let line = rx
                .recv_timeout(Duration::from_secs(60))
                .expect("the child stopped reporting");
            note(&line);
            if line.starts_with("PUT ") {
                if let_pass == 0 {
                    break;
                }
                let_pass -= 1;
            }
        }
        std::thread::sleep(Duration::from_micros(rng.next_u64().unwrap() % window));
        child.kill().unwrap();
        let status = child.wait().unwrap();
        assert_eq!(status.signal(), Some(9), "the child ended by itself");
        reader.join().unwrap();
        for line in rx.try_iter() {
            note(&line);
        }

        for id in &acked {
            let key = remote_object_key(KILL_DS, *id);
            assert!(
                store.get_object(&key).unwrap() == upload_body(*id),
                "acknowledged object {id} is not what was uploaded"
            );
            store.delete_object(&key).unwrap();
        }
        acked_total += acked.len();
        next_id = in_flight.or(acked.last().copied()).unwrap() + 1;
        let Some(id) = in_flight else {
            outside += 1;
            continue;
        };
        cut += 1;
        let (key, body) = (remote_object_key(KILL_DS, id), upload_body(id));
        match store.get_object(&key) {
            Ok(found) => {
                assert!(found == body, "a cut upload left a damaged object {id}");
                complete += 1;
            }
            Err(e) => {
                assert_eq!(e.kind(), ErrorKind::NotFound, "{e}");
                absent += 1;
            }
        }
        // The server may still finish the cut upload by itself, so both answers are right.
        if let Err(e) = store.put_object(&key, &body, create) {
            assert_eq!(e.kind(), ErrorKind::AlreadyExists, "{e}");
        }
        assert!(
            store.get_object(&key).unwrap() == body,
            "object {id} is wrong after the retry"
        );
        store.delete_object(&key).unwrap();
    }
    assert!(
        absent > 0,
        "no kill stopped an upload before the server had all of it"
    );
    println!(
        "s3_lab PASS: {cut} uploads cut by SIGKILL ({absent} absent, {complete} complete), \
         {outside} kills outside an upload, {acked_total} acknowledged objects verified"
    );
}

#[test]
#[ignore = "helper spawned by s3_lab_sigkill_during_upload"]
fn s3_lab_child_uploader() {
    let Ok(prefix) = std::env::var("NEROFS_S3_CHILD_PREFIX") else {
        return;
    };
    let first: u64 = std::env::var("NEROFS_S3_CHILD_FIRST_ID")
        .unwrap()
        .parse()
        .unwrap();
    let store = env_store(&prefix);
    let report = |line: String| {
        let mut out = std::io::stdout().lock();
        writeln!(out, "{line}").unwrap();
        out.flush().unwrap();
    };
    for id in first..=u64::MAX {
        let body = upload_body(id);
        // libtest leaves its own text on the current line; start a new one.
        report(format!("\nPUT {id}"));
        store
            .put_object(
                &remote_object_key(KILL_DS, id),
                &body,
                PutOpts {
                    if_not_exists: true,
                },
            )
            .unwrap();
        report(format!("ACK {id}"));
    }
}
