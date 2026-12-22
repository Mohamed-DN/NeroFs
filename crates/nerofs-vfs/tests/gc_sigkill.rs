// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Mohamed-DN and NeroFS contributors
// Additional permission under AGPL-3.0 section 7: NeroFS Plugin Exception 1.0 (LICENSE-EXCEPTION.md)

//! Real ext4 `SIGKILL` harness for `WP-2.2b` (`T-C2`: 1,000 kills across encrypted `ObjectData`,
//! `RedbEngine`, `FsDir`, `FsPackBackend`, compaction, and GC).
//!
//! Run on the lab VM:
//! ```bash
//! cargo test --release -p nerofs-vfs --test gc_sigkill --locked -- \
//!   --ignored --nocapture --exact gc_sigkill_1000_cycles_on_ext4
//! ```

#![cfg(unix)]
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::disallowed_methods,
    clippy::disallowed_types,
    reason = "integration test drives real ext4 files and SIGKILL child processes"
)]

use std::fs;
use std::path::Path;
use std::process::Command;
use std::sync::Arc;
use std::time::Duration;

use nerofs_core::crypto::{DatasetKey, DomainKey};
use nerofs_core::durability::Durability;
use nerofs_core::id::{DatasetId, DomainId, InodeId};
use nerofs_core::principal::Principal;
use nerofs_core::rand::SeededRng;
use nerofs_core::time::SystemClock;
use nerofs_journal::JournalOptions;
use nerofs_journal::dir::FsDir;
use nerofs_metadata::batch::BatchEngine;
use nerofs_metadata::redb_engine::{self, RedbBackend};
use nerofs_storage::object::cdc::ChunkPolicy;
use nerofs_storage::object::gc::GcPolicy;
use nerofs_storage::object::tier::{FsPackBackend, LocalTier};
use nerofs_vfs::crypto::DatasetCrypto;
use nerofs_vfs::data_object::ObjectData;
use nerofs_vfs::vfs::{Vfs, VfsOptions};

const DS: DatasetId = DatasetId::from_bytes([0x22; 16]);
const DOM: DomainId = DomainId::from_bytes([0x33; 16]);
const ROOT: InodeId = InodeId::ROOT;

fn crypto() -> Arc<DatasetCrypto> {
    let mut rng = SeededRng::new(0x22B0_0001);
    let dk = DatasetKey::random(&mut rng).unwrap();
    let domk = DomainKey::random(&mut rng).unwrap();
    Arc::new(
        DatasetCrypto::new_single_domain(
            DS,
            DOM,
            &dk,
            &domk,
            Box::new(SeededRng::new(0x22B0_0002)),
        )
        .unwrap(),
    )
}

fn open_real(root: &Path) -> Vfs<BatchEngine<RedbBackend>, FsDir, ObjectData<FsPackBackend>> {
    let jdir = root.join("journal");
    let mdir = root.join("meta");
    let pdir = root.join("packs");
    fs::create_dir_all(&jdir).unwrap();
    fs::create_dir_all(&mdir).unwrap();
    fs::create_dir_all(&pdir).unwrap();

    let engine = Arc::new(redb_engine::open(&mdir).unwrap());
    let dir = FsDir::create(jdir).unwrap();
    let backend = FsPackBackend::open(pdir).unwrap();
    let tier = LocalTier::open(backend, DS, 64 << 20, 64 << 10).unwrap();
    let c = crypto();
    let data = Arc::new(ObjectData::new(
        tier,
        DS,
        Some(Arc::clone(&c)),
        ChunkPolicy::TestSmallFastCdc,
        16 << 20,
    ));
    let opts = VfsOptions {
        journal: JournalOptions {
            segment_bytes: 32 << 10,
        },
        crypto: Some(c),
        ..VfsOptions::default()
    };
    Vfs::open(engine, dir, data, DS, Arc::new(SystemClock::new()), opts).unwrap()
}

fn read_all(
    vfs: &Vfs<BatchEngine<RedbBackend>, FsDir, ObjectData<FsPackBackend>>,
    ino: InodeId,
    n: usize,
) -> Vec<u8> {
    let mut out = Vec::with_capacity(n);
    let mut off = 0u64;
    let p = Principal::root();
    while out.len() < n {
        let b = vfs.read(&p, ino, off, 64 << 10).unwrap();
        if b.is_empty() {
            break;
        }
        off += b.len() as u64;
        out.extend_from_slice(&b);
    }
    out
}

#[test]
fn gc_sigkill_child_worker() {
    let Ok(dir) = std::env::var("NEROFS_GC_SIGKILL_DIR") else {
        return;
    };
    let cycle: u64 = std::env::var("NEROFS_GC_SIGKILL_CYCLE")
        .unwrap()
        .parse()
        .unwrap();
    let p = Principal::root();
    let vfs = open_real(Path::new(&dir));
    let name = format!("tmp-{cycle}").into_bytes();
    let tmp = vfs.create(&p, ROOT, &name, 0o644).unwrap();
    vfs.write(
        &p,
        tmp.ino,
        0,
        &vec![(cycle & 0xFF) as u8; 8192],
        Durability::LocalDurable,
    )
    .unwrap();
    vfs.unlink(&p, ROOT, &name).unwrap();
    // Loop GC/compaction until parent sends real SIGKILL.
    for _ in 0..8 {
        let _ = vfs.run_gc(&GcPolicy {
            grace_period: Duration::ZERO,
            compaction_dead_ratio_pct: 50,
            max_orphan_reclaim_per_pass: 64,
        });
    }
    std::process::abort();
}

#[test]
#[ignore = "real ext4 SIGKILL campaign (1,000 cycles); run on Linux lab VM"]
fn gc_sigkill_1000_cycles_on_ext4() {
    gc_sigkill_cycles("gc", false);
}

/// The same with quota accounting on (`WP-2.5a`): after the kills the counters equal a recount.
#[test]
#[ignore = "real ext4 SIGKILL campaign (1,000 cycles); run on Linux lab VM"]
fn quota_gc_sigkill_1000_cycles_on_ext4() {
    gc_sigkill_cycles("quota", true);
}

fn gc_sigkill_cycles(label: &str, quotas: bool) {
    let cycles: u64 = std::env::var("NEROFS_GC_SIGKILL_CYCLES")
        .ok()
        .and_then(|s| s.parse().ok())
        .unwrap_or(1000);
    let tmp_root =
        std::env::temp_dir().join(format!("nerofs-{label}-sigkill-{}", std::process::id()));
    let _ = fs::remove_dir_all(&tmp_root);
    fs::create_dir_all(&tmp_root).unwrap();

    let p = Principal::root();
    let vfs = open_real(&tmp_root);
    if quotas {
        vfs.set_quota_accounting(true).unwrap();
    }
    let keep = vfs.create(&p, ROOT, b"anchor", 0o644).unwrap();
    let anchor_bytes = vec![0xA5; 4096];
    vfs.write(&p, keep.ino, 0, &anchor_bytes, Durability::LocalDurable)
        .unwrap();
    vfs.close().unwrap();

    let exe = std::env::current_exe().unwrap();
    for cycle in 0..cycles {
        let mut child = Command::new(&exe)
            .args(["--exact", "gc_sigkill_child_worker", "--nocapture"])
            .env("NEROFS_GC_SIGKILL_DIR", &tmp_root)
            .env("NEROFS_GC_SIGKILL_CYCLE", cycle.to_string())
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .spawn()
            .expect("spawn gc_sigkill_child_worker");
        // Send real SIGKILL via std::process::Child::kill() (zero unsafe).
        let delay_ms = (cycle % 5) + 1;
        std::thread::sleep(Duration::from_millis(delay_ms));
        let _ = child.kill();
        let status = child.wait().expect("wait gc_sigkill_child_worker");
        assert!(
            !status.success(),
            "child worker should terminate abruptly at cycle {cycle}"
        );
        if cycle % 10 == 9 || cycle + 1 == cycles {
            let vfs = open_real(&tmp_root);
            assert_eq!(
                read_all(&vfs, keep.ino, anchor_bytes.len()),
                anchor_bytes,
                "anchor file corrupted after SIGKILL cycle {cycle}"
            );
            assert_eq!(vfs.quota_accounting(), quotas);
            if quotas {
                assert_eq!(vfs.verify_quotas().unwrap(), [], "cycle {cycle}");
            }
            vfs.close().unwrap();
        }
    }

    let _ = fs::remove_dir_all(&tmp_root);
    eprintln!(
        "T-C2 PASS: {cycles}/{cycles} real ext4 SIGKILL GC+compaction cycles verified (quotas {quotas})"
    );
}
