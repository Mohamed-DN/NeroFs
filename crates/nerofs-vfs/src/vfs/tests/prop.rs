// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Mohamed-DN and NeroFS contributors
// Additional permission under AGPL-3.0 section 7: NeroFS Plugin Exception 1.0 (LICENSE-EXCEPTION.md)

//! Property test against the reference model (`WP-1.5.md` §8.2, R-1.5-13, R-1.5-18).
//!
//! The same operation sequence runs on the production VFS (`MemEngine` + `SimDir` + `SimData`,
//! hand-driven applier) and on the model, with one `ManualClock` that only moves forward between
//! operations. Applier steps and checkpoints happen at random points, so reads see the overlay
//! in every mix of applied and pending records. Every outcome is compared (including the ids
//! of created inodes), the full state every eight steps and at the end, and again after a clean
//! close and reopen. `NEROFS_VFS_PROPTEST_CASES` sets the number of sequences (CI default
//! 1 000; the lab run uses ≥ 10 000), `NEROFS_VFS_PROPTEST_OPS` their length (default 60).

use std::time::Duration;

use nerofs_core::rand::{Rng, SeededRng};

use super::crash::Stack;
use super::{env_count, manual_options, model_state, run_vfs, vfs_state};
use crate::model::{self, Model, Outcome};
use crate::vfs::VfsOptions;

fn options(seed: u64) -> VfsOptions {
    VfsOptions {
        // Some sequences checkpoint often (and retire segments), some never.
        checkpoint_bytes: if seed.is_multiple_of(3) {
            2000
        } else {
            u64::MAX
        },
        batch_records: 1 + (seed % 5) as usize,
        ..manual_options()
    }
}

fn sequence(seed: u64, ops: u64) {
    let s = Stack::new();
    let v = s.open(options(seed)).unwrap();
    let mut m = Model::new(&*s.clock);
    let mut rng = SeededRng::new(seed);
    for step in 0..ops {
        let op = model::generate_op(&mut rng, &m);
        let want = model::apply(&mut m, &op, &*s.clock);
        if want == Outcome::ModelLimit {
            // The generator never produces one; stop rather than compare a model artefact.
            break;
        }
        let got = run_vfs(&v, &op);
        assert_eq!(got, want, "seed {seed} step {step}: {op:?}");
        s.clock
            .advance(Duration::from_millis(rng.next_u64().unwrap() % 1500));
        match rng.next_u64().unwrap() % 10 {
            0..=2 => {
                v.apply_pending().unwrap();
            }
            3 => v.checkpoint().unwrap(),
            _ => {}
        }
        if step % 8 == 7 {
            assert_eq!(
                vfs_state(&v).unwrap(),
                model_state(&m),
                "seed {seed} step {step}"
            );
        }
    }
    assert_eq!(m.model_limit_hits(), 0);
    m.check_invariants().unwrap();
    assert_eq!(
        vfs_state(&v).unwrap(),
        model_state(&m),
        "seed {seed} at the end"
    );
    v.close().unwrap();
    let v = s.open(options(seed)).unwrap();
    assert_eq!(
        vfs_state(&v).unwrap(),
        model_state(&m),
        "seed {seed} after reopen"
    );
}

#[test]
fn vfs_agrees_with_the_model() {
    let cases = env_count("NEROFS_VFS_PROPTEST_CASES", 1000);
    let ops = env_count("NEROFS_VFS_PROPTEST_OPS", 60);
    let base = env_count("NEROFS_VFS_PROPTEST_SEED", 0x5eed_0000);
    for c in 0..cases {
        sequence(base.wrapping_add(c), ops);
    }
    println!("property test: {cases} sequences of {ops} operations agree with the model");
}
