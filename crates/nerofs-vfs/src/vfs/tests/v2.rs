// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Mohamed-DN and NeroFS contributors
// Additional permission under AGPL-3.0 section 7: NeroFS Plugin Exception 1.0 (LICENSE-EXCEPTION.md)

//! WP-2.1b tests: schema v2 encrypted & unencrypted VFS datasets, canary zero-plaintext scan,
//! `Q2-15` v1 refusal, `ADR-0014 D1` key/mode enforcement, `PC-4` readdir stability, `Q2-09`
//! `erase_log_redaction`, and encrypted model/property + crash-recovery checks.

use std::collections::BTreeSet;
use std::ops::Bound;
use std::sync::{Arc, Mutex, PoisonError};

use nerofs_core::ErrorKind;
use nerofs_core::crypto::{DatasetKey, DomainKey, unkeyed_tag};
use nerofs_core::durability::Durability;
use nerofs_core::id::{DomainId, InodeId};
use nerofs_core::principal::Principal;
use nerofs_core::rand::SeededRng;
use nerofs_journal::dir::{JournalDir, JournalFile};
use nerofs_metadata::engine::{MetadataEngine, ReadTxn, WriteTxn};
use nerofs_metadata::schema::{FormatRecord, format_key};
use tracing::field::{Field, Visit};
use tracing::{Event, Level, Subscriber};
use tracing_subscriber::layer::{Context, SubscriberExt};
use tracing_subscriber::{Layer, Registry};

use super::crash::Stack;
use super::{DATASET, manual_options, model_state, vfs_state};
use crate::crypto::DatasetCrypto;
use crate::model::{self, Model, Outcome};
use crate::vfs::{SetAttr, VfsOptions};

const ROOT: InodeId = InodeId::ROOT;

fn root() -> Principal {
    Principal::root()
}

fn make_crypto(seed: u64) -> Arc<DatasetCrypto> {
    let mut rng = SeededRng::new(seed);
    let ds_key = DatasetKey::random(&mut rng).unwrap();
    let dom_key = DomainKey::random(&mut rng).unwrap();
    let dom_id = DomainId::from_bytes([0xD2; 16]);
    Arc::new(
        DatasetCrypto::new_single_domain(
            DATASET,
            dom_id,
            &ds_key,
            &dom_key,
            Box::new(SeededRng::new(seed.wrapping_add(1))),
        )
        .unwrap(),
    )
}

fn encrypted_options(crypto: Arc<DatasetCrypto>) -> VfsOptions {
    VfsOptions {
        crypto: Some(crypto),
        ..manual_options()
    }
}

fn contains_subslice(haystack: &[u8], needle: &[u8]) -> bool {
    !needle.is_empty() && haystack.windows(needle.len()).any(|w| w == needle)
}

#[test]
fn v1_dataset_refused_with_copy_out_message() {
    let s = Stack::new();
    let v = s.open(manual_options()).unwrap();
    v.close().unwrap();

    let dom = DomainId::from_bytes([0u8; 16]);
    let mut rec = FormatRecord::current_unencrypted(DATASET, dom);
    rec.stamp.version = 1;
    {
        let mut w = s.engine.inner.write().unwrap();
        w.put(&format_key(), &rec.encode()).unwrap();
        w.commit(nerofs_metadata::engine::Commit::Checkpoint)
            .unwrap();
    }

    let err = s.open(manual_options()).unwrap_err();
    assert_eq!(err.kind(), ErrorKind::UnsupportedFormat);
    assert!(
        err.to_string().contains("copy data out and recreate"),
        "unexpected error: {err}"
    );
}

#[test]
fn encrypted_dataset_requires_keys_and_unencrypted_refuses_keys() {
    // Encrypted dataset opened without keys -> InvalidConfig.
    let s_enc = Stack::new();
    let c = make_crypto(1);
    let v = s_enc.open(encrypted_options(Arc::clone(&c))).unwrap();
    v.create(&root(), ROOT, b"secret.txt", 0o600).unwrap();
    v.close().unwrap();
    let err = s_enc.open(manual_options()).unwrap_err();
    assert_eq!(err.kind(), ErrorKind::InvalidConfig);

    // Encrypted dataset opened with keys succeeds and reads back cleanly.
    let v = s_enc.open(encrypted_options(c)).unwrap();
    assert!(v.lookup(&root(), ROOT, b"secret.txt").is_ok());
    v.close().unwrap();

    // Unencrypted dataset opened with keys -> InvalidConfig.
    let s_plain = Stack::new();
    let v = s_plain.open(manual_options()).unwrap();
    v.create(&root(), ROOT, b"plain.txt", 0o644).unwrap();
    v.close().unwrap();
    let err = s_plain.open(encrypted_options(make_crypto(2))).unwrap_err();
    assert_eq!(err.kind(), ErrorKind::InvalidConfig);
}

#[test]
fn encrypted_dataset_zero_plaintext_in_raw_engine_and_journal() {
    let canary_name = b"TOP_SECRET_CANARY_NAME_948271";
    let canary_dir = b"CONFIDENTIAL_DIR_771829";
    let canary_sym = b"../HIDDEN_SYMLINK_TARGET_662910";
    let canary_content = b"ULTRA_SECRET_PAYLOAD_BYTES_314159265358979";
    let canary_hash = unkeyed_tag(canary_content).to_bytes();

    let crypto = make_crypto(0x21B0);
    let s = Stack::new();
    let v = s.open(encrypted_options(Arc::clone(&crypto))).unwrap();
    let d = v.mkdir(&root(), ROOT, canary_dir, 0o755).unwrap().ino;
    let f = v.create(&root(), d, canary_name, 0o644).unwrap().ino;
    let _l = v
        .symlink(&root(), d, b"sym_canary_link", canary_sym)
        .unwrap();
    v.write(&root(), f, 0, canary_content, Durability::LocalDurable)
        .unwrap();
    v.apply_pending().unwrap();
    v.sync().unwrap();
    // Do NOT checkpoint yet so journal still contains all records for scanning.
    let want = v.read(&root(), f, 0, 128).unwrap();
    assert_eq!(want, canary_content);
    drop(v);

    // Scan every raw metadata KV key and value.
    let rows = s
        .engine
        .inner
        .read()
        .unwrap()
        .range(Bound::Unbounded, Bound::Unbounded, usize::MAX)
        .unwrap();
    assert!(!rows.is_empty());
    for (k, val) in &rows {
        for needle in [
            &canary_name[..],
            &canary_dir[..],
            &canary_sym[..],
            &canary_content[..],
            &canary_hash[..],
        ] {
            assert!(!contains_subslice(k, needle), "canary leaked in engine key");
            assert!(
                !contains_subslice(val, needle),
                "canary leaked in engine value"
            );
        }
    }

    // Scan every raw journal segment file.
    let segs = s.dir.list().unwrap();
    assert!(!segs.is_empty());
    for seg in segs {
        let raw = s.dir.open(&seg).unwrap().read_all().unwrap();
        for needle in [
            &canary_name[..],
            &canary_dir[..],
            &canary_sym[..],
            &canary_content[..],
            &canary_hash[..],
        ] {
            assert!(
                !contains_subslice(&raw, needle),
                "canary leaked in journal segment {seg}"
            );
        }
    }

    // Reopen with the same keys and confirm full recovery & decryption.
    let v2 = s.open(encrypted_options(crypto)).unwrap();
    let d2 = v2.lookup(&root(), ROOT, canary_dir).unwrap().ino;
    let f2 = v2.lookup(&root(), d2, canary_name).unwrap().ino;
    assert_eq!(v2.read(&root(), f2, 0, 128).unwrap(), canary_content);
    let sym2 = v2.lookup(&root(), d2, b"sym_canary_link").unwrap().ino;
    assert_eq!(v2.readlink(sym2).unwrap(), canary_sym);
    v2.close().unwrap();
}

#[test]
fn pc4_readdir_stability_under_concurrent_mutations() {
    for encrypted in [false, true] {
        let s = Stack::new();
        let opts = if encrypted {
            encrypted_options(make_crypto(0x5040))
        } else {
            manual_options()
        };
        let v = s.open(opts).unwrap();
        for i in 0..20u32 {
            v.create(&root(), ROOT, format!("keep-{i:02}").as_bytes(), 0o644)
                .unwrap();
        }
        v.create(&root(), ROOT, b"ephemeral-a", 0o644).unwrap();
        v.create(&root(), ROOT, b"ephemeral-b", 0o644).unwrap();

        let mut seen = BTreeSet::new();
        let mut cookie = 0u64;
        let mut verifier = 0u64;
        let mut step = 0usize;
        loop {
            let page = v.readdir(&root(), ROOT, cookie, verifier, 3).unwrap();
            verifier = page.verifier;
            for e in page.entries {
                assert!(
                    seen.insert(e.name.clone()),
                    "duplicate entry {:?} (encrypted={encrypted})",
                    e.name
                );
                cookie = e.cookie;
            }
            if step == 1 {
                v.create(&root(), ROOT, b"added-during-scan", 0o644)
                    .unwrap();
                let _ = v.unlink(&root(), ROOT, b"ephemeral-a");
            }
            if step == 2 {
                let _ = v.rename(&root(), ROOT, b"ephemeral-b", ROOT, b"renamed-during-scan");
            }
            step += 1;
            if page.eof {
                break;
            }
        }
        for i in 0..20u32 {
            assert!(
                seen.contains(format!("keep-{i:02}").as_bytes()),
                "stable entry keep-{i:02} missed (encrypted={encrypted})"
            );
        }
        v.close().unwrap();
    }
}

static LOG_TEST_LOCK: Mutex<()> = Mutex::new(());

struct CaptureLogs(Arc<Mutex<Vec<String>>>);

#[derive(Default)]
struct TextVisit(String);

impl Visit for TextVisit {
    fn record_debug(&mut self, field: &Field, value: &dyn std::fmt::Debug) {
        self.0.push_str(field.name());
        self.0.push('=');
        self.0.push_str(&format!("{value:?} "));
    }
}

impl<S: Subscriber> Layer<S> for CaptureLogs {
    fn on_event(&self, event: &Event<'_>, _ctx: Context<'_, S>) {
        if *event.metadata().level() <= Level::INFO {
            let mut tv = TextVisit::default();
            event.record(&mut tv);
            if let Ok(mut list) = self.0.lock() {
                list.push(tv.0);
            }
        }
    }
}

#[test]
fn erase_log_redaction() {
    let _guard = LOG_TEST_LOCK.lock().unwrap_or_else(PoisonError::into_inner);
    let canary_name = "LOG_CANARY_FILENAME_551234";
    let canary_data = "LOG_CANARY_CONTENT_991122";
    let captured = Arc::new(Mutex::new(Vec::new()));
    let subscriber = Registry::default().with(CaptureLogs(Arc::clone(&captured)));

    tracing::subscriber::with_default(subscriber, || {
        tracing::callsite::rebuild_interest_cache();
        let crypto = make_crypto(0x9090);
        let s = Stack::new();
        let v = s.open(encrypted_options(Arc::clone(&crypto))).unwrap();
        let f = v
            .create(&root(), ROOT, canary_name.as_bytes(), 0o600)
            .unwrap()
            .ino;
        v.write(
            &root(),
            f,
            0,
            canary_data.as_bytes(),
            Durability::LocalDurable,
        )
        .unwrap();
        v.setattr(
            &root(),
            f,
            SetAttr {
                size: Some(10),
                ..SetAttr::default()
            },
        )
        .unwrap();
        v.close().unwrap();
        // Reopen with mismatched root_mode to trigger a warn log too.
        let mut opts = encrypted_options(crypto);
        opts.root_mode = 0o700;
        let v2 = s.open(opts).unwrap();
        v2.close().unwrap();
    });

    let logs = captured.lock().unwrap_or_else(PoisonError::into_inner);
    for line in logs.iter() {
        assert!(
            !line.contains(canary_name),
            "filename leaked into info+ log: {line}"
        );
        assert!(
            !line.contains(canary_data),
            "content leaked into info+ log: {line}"
        );
    }
}

#[test]
fn encrypted_v2_matches_reference_model_property() {
    let cases = super::env_count("NEROFS_VFS_ENC_PROPTEST_CASES", 40);
    let ops = super::env_count("NEROFS_VFS_ENC_PROPTEST_OPS", 60);
    let base = super::env_count("NEROFS_VFS_ENC_PROPTEST_SEED", 0);
    for seed in base..base + cases {
        let crypto = make_crypto(seed.wrapping_add(100));
        let s = Stack::new();
        let v = s.open(encrypted_options(Arc::clone(&crypto))).unwrap();
        let mut m = Model::new(&*s.clock);
        let mut rng = SeededRng::new(seed.wrapping_add(0x21B_CAFE));
        for step in 0..ops {
            let call = model::generate_call(&mut rng, &m);
            let want = model::apply(&mut m, &call, &*s.clock);
            if want == Outcome::ModelLimit {
                break;
            }
            let got = super::run_vfs(&v, &call);
            assert_eq!(got, want, "encrypted seed={seed} step={step}: {call:?}");
        }
        v.sync().unwrap();
        v.apply_pending().unwrap();
        let st_before = vfs_state(&v).unwrap();
        assert_eq!(
            st_before,
            model_state(&m),
            "encrypted model mismatch seed={seed}"
        );
        v.close().unwrap();

        let v2 = s.open(encrypted_options(crypto)).unwrap();
        assert_eq!(vfs_state(&v2).unwrap(), st_before, "reopen seed={seed}");
        v2.close().unwrap();
    }
}

#[test]
fn encrypted_v2_crash_recovery_sweep() {
    let points = super::env_count("NEROFS_VFS_ENC_CRASH_SEEDS", 24);
    let base = super::env_count("NEROFS_VFS_ENC_CRASH_SEED", 0x21B0_C000);
    for p in 0..points {
        let seed = base.wrapping_add(p);
        let opts = VfsOptions {
            checkpoint_bytes: 3000,
            crypto: Some(make_crypto(seed.wrapping_add(0x5000))),
            ..manual_options()
        };
        let mix = &super::crash::MIXES[(seed % super::crash::MIXES.len() as u64) as usize];
        super::crash::sweep_point_with_options(seed, mix, opts);
    }
    println!("encrypted v2 crash sweep: {points} crash points passed");
}

#[test]
fn v2_format_unknown_ro_compat_and_incompat() {
    let s = Stack::new();
    let crypto = make_crypto(0x777);
    let v = s.open(encrypted_options(Arc::clone(&crypto))).unwrap();
    v.create(&root(), ROOT, b"existing", 0o644).unwrap();
    v.close().unwrap();

    // Unknown incompat bit refuses open with UnsupportedFormat.
    let mut rec = FormatRecord::current_encrypted(DATASET, crypto.default_domain());
    rec.stamp.incompat |= 1 << 7;
    {
        let mut w = s.engine.inner.write().unwrap();
        w.put(&format_key(), &rec.encode()).unwrap();
        w.commit(nerofs_metadata::engine::Commit::Checkpoint)
            .unwrap();
    }
    assert_eq!(
        s.open(encrypted_options(Arc::clone(&crypto)))
            .unwrap_err()
            .kind(),
        ErrorKind::UnsupportedFormat
    );

    // Newer version refuses open with UnsupportedFormat.
    let mut rec = FormatRecord::current_encrypted(DATASET, crypto.default_domain());
    rec.stamp.version = 3;
    {
        let mut w = s.engine.inner.write().unwrap();
        w.put(&format_key(), &rec.encode()).unwrap();
        w.commit(nerofs_metadata::engine::Commit::Checkpoint)
            .unwrap();
    }
    assert_eq!(
        s.open(encrypted_options(Arc::clone(&crypto)))
            .unwrap_err()
            .kind(),
        ErrorKind::UnsupportedFormat
    );

    // Unknown ro_compat bit opens read-only automatically via Vfs::open and refuses mutations.
    let mut rec = FormatRecord::current_encrypted(DATASET, crypto.default_domain());
    rec.stamp.ro_compat |= 1 << 5;
    {
        let mut w = s.engine.inner.write().unwrap();
        w.put(&format_key(), &rec.encode()).unwrap();
        w.commit(nerofs_metadata::engine::Commit::Checkpoint)
            .unwrap();
    }
    let ro = s.open(encrypted_options(crypto)).unwrap();
    assert!(ro.lookup(&root(), ROOT, b"existing").is_ok());
    assert!(
        ro.failures()
            .contains(&crate::vfs::FailureCause::ReadOnlyFormat)
    );
    assert_eq!(
        ro.create(&root(), ROOT, b"denied", 0o644)
            .unwrap_err()
            .kind(),
        ErrorKind::ReadOnly
    );
    drop(ro);
}
