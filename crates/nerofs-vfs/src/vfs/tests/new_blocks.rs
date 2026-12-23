// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Mohamed-DN and NeroFS contributors
// Additional permission under AGPL-3.0 section 7: NeroFS Plugin Exception 1.0 (LICENSE-EXCEPTION.md)

//! Writes to new blocks of a data file whose data never reaches the disk (see `data_native`): after recovery
//! every byte is what was acknowledged, also around the written bytes and behind the end of the file.
//!
//! `SimData` keeps such a block with old contents (`expose_old_blocks`, on in every [`Stack`]).

use nerofs_core::durability::Durability;
use nerofs_core::id::InodeId;
use nerofs_core::rand::{Rng, SeededRng};

use super::crash::{Stack, TVfs};
use super::{manual_options, root};
use crate::record::Record;
use crate::vfs::SetAttr;

const BLOCK: u64 = 4096;

#[derive(Debug, Clone, Copy)]
enum Step {
    Write(u64, usize),
    Size(u64),
    Punch(u64, u64),
    Apply,
    Checkpoint,
}
use Step::{Apply, Checkpoint, Punch, Size, Write};

fn run(v: &TVfs, f: InodeId, bytes: &mut Vec<u8>, step: Step, fill: u8) {
    let r = root();
    match step {
        Write(off, n) => {
            let data = vec![fill; n];
            let reply = v
                .write(&r, f, off, &data, Durability::LocalDurable)
                .unwrap();
            assert_eq!(reply.written as usize, n);
            let (off, end) = (off as usize, off as usize + n);
            bytes.resize(bytes.len().max(end), 0);
            bytes[off..end].copy_from_slice(&data);
        }
        Size(n) => {
            let set = SetAttr {
                size: Some(n),
                ..SetAttr::default()
            };
            v.setattr(&r, f, set).unwrap();
            bytes.resize(n as usize, 0);
        }
        Punch(off, n) => {
            v.punch_hole(&r, f, off, n).unwrap();
            let end = bytes.len().min((off + n) as usize);
            if let Some(range) = bytes.get_mut(off as usize..end) {
                range.fill(0);
            }
        }
        Apply => {
            v.apply_pending().unwrap();
        }
        Checkpoint => v.checkpoint().unwrap(),
    }
}

fn check(v: &TVfs, f: InodeId, bytes: &[u8], ctx: &str) {
    let got = v.read(&root(), f, 0, 1 << 20).unwrap();
    assert_eq!(got.len(), bytes.len(), "{ctx}: size");
    if let Some(i) = (0..got.len()).find(|&i| got[i] != bytes[i]) {
        panic!("{ctx}: byte {i} is {:#x}, not {:#x}", got[i], bytes[i]);
    }
}

/// Runs `steps`, loses the data, recovers and compares; then lets the file grow over what may be
/// behind its end.
fn lose_and_recover(steps: &[Step], rng: &mut SeededRng, ctx: &str) {
    let mut s = Stack::new();
    let v = s.open(manual_options()).unwrap();
    let f = v.create(&root(), InodeId::ROOT, b"f", 0o644).unwrap().ino;
    let mut bytes = Vec::new();
    for (i, step) in steps.iter().enumerate() {
        run(&v, f, &mut bytes, *step, 1 + (i % 200) as u8);
        check(&v, f, &bytes, &format!("{ctx}, live after step {i}"));
    }
    // Either the sync reports the error, or the machine stops before anybody asks.
    if rng.next_u64().unwrap().is_multiple_of(2) {
        v.apply_pending().unwrap();
        s.data.fail_sync_in(0).unwrap();
        // Without anything new the checkpoint does nothing.
        let _ = v.checkpoint();
    }
    drop(v);
    s.crash(true, rng);
    // Now and then the recovery dies too, as often as it likes to.
    for _ in 0..rng.next_u64().unwrap() % 3 {
        s.cd.arm(rng.next_u64().unwrap() % 12, None);
        drop(s.open(manual_options()));
        s.crash(true, rng);
    }
    let v = s.open(manual_options()).unwrap();
    check(&v, f, &bytes, &format!("{ctx}, recovered"));
    let grown = bytes.len() as u64 + 2 * BLOCK;
    run(&v, f, &mut bytes, Size(grown), 0);
    v.apply_pending().unwrap();
    check(&v, f, &bytes, &format!("{ctx}, grown"));
    v.close().unwrap();
}

#[test]
fn lost_writes_to_new_blocks_never_show_old_contents() {
    let cases: [(&str, &[Step]); 12] = [
        ("write behind a gap", &[Write(36, 6)]),
        (
            "hole older than the checkpoint",
            &[Size(3 * BLOCK), Checkpoint, Write(5000, 6)],
        ),
        (
            "hole at the end of a short file",
            &[Size(42), Checkpoint, Write(5, 5)],
        ),
        (
            "end of the file in a new block",
            &[Write(0, 42), Checkpoint, Write(BLOCK, 7)],
        ),
        (
            "cut, then written behind the cut",
            &[Write(0, 9000), Checkpoint, Size(3), Write(5571, 9)],
        ),
        (
            "cut and grown",
            &[
                Write(0, 9000),
                Checkpoint,
                Size(4100),
                Size(9000),
                Write(8500, 3),
            ],
        ),
        (
            "cut below a block that is written next",
            &[
                Write(0, 9000),
                Checkpoint,
                Size(10),
                Size(9000),
                Checkpoint,
                Write(5000, 3),
            ],
        ),
        (
            "two writes around a checkpoint",
            &[Size(BLOCK), Write(100, 5), Checkpoint, Write(300, 5)],
        ),
        (
            "two writes, the first applied",
            &[Size(BLOCK), Checkpoint, Write(100, 5), Apply, Write(300, 5)],
        ),
        (
            "part of a block with data is cut and punched",
            &[
                Write(0, 4096),
                Checkpoint,
                Size(3000),
                Punch(10, 20),
                Write(2000, 5),
            ],
        ),
        (
            "punch of a hole",
            &[Size(3 * BLOCK), Checkpoint, Punch(100, 5000)],
        ),
        (
            "punch up to the end of the file",
            &[Size(BLOCK + 100), Checkpoint, Punch(0, BLOCK + 100)],
        ),
    ];
    for (name, steps) in cases {
        for seed in 0..40 {
            let mut rng = SeededRng::new(seed);
            lose_and_recover(steps, &mut rng, &format!("{name}, seed {seed}"));
        }
    }
}

#[test]
fn random_edits_survive_lost_writes_to_new_blocks() {
    for seed in 0..super::env_count("NEROFS_VFS_NEW_BLOCK_CASES", 1500) {
        let mut rng = SeededRng::new(seed ^ 0x6e65_7762);
        let mut below = |n: u64| rng.next_u64().unwrap() % n;
        let steps: Vec<Step> = (0..=below(14))
            .map(|_| match below(10) {
                0..=3 => Write(below(4 * BLOCK), 1 + below(300) as usize),
                4 => Write(below(4) * BLOCK, 1 + below(9000) as usize),
                5 | 6 => Size(below(5 * BLOCK)),
                7 => Punch(below(4 * BLOCK), 1 + below(9000)),
                8 => Apply,
                _ => Checkpoint,
            })
            .collect();
        lose_and_recover(&steps, &mut rng, &format!("seed {seed}, {steps:?}"));
    }
}

/// The pad is taken from what the file shows, only where the host has no data, and never beyond the
/// end of the file.
#[test]
fn only_writes_to_new_blocks_are_padded() {
    let s = Stack::new();
    let v = s.open(manual_options()).unwrap();
    let f = v.create(&root(), InodeId::ROOT, b"f", 0o644).unwrap().ino;
    let logged = |step: Step| {
        run(&v, f, &mut vec![0; 20_000], step, 7);
        let ov = v.overlay_read().unwrap();
        let (_, last) = ov.data_of(f).unwrap().back().unwrap();
        match last.inner() {
            Record::Write(w) => (w.offset, w.data.len()),
            other => panic!("{other:?}"),
        }
    };
    assert_eq!(logged(Write(0, 10)), (0, 10), "a new file");
    assert_eq!(logged(Write(10, 10)), (10, 10), "appended to a new block");
    assert_eq!(logged(Write(5000, 10)), (4096, 914), "behind a gap");
    assert_eq!(logged(Write(30, 3)), (30, 3), "the block is in the journal");
    run(&v, f, &mut Vec::new(), Size(20_000), 0);
    v.apply_pending().unwrap();
    assert_eq!(logged(Write(5100, 3)), (5100, 3), "the host has the block");
    assert_eq!(logged(Write(9000, 3)), (8192, 4096), "inside a hole");
    assert_eq!(logged(Write(19_000, 3)), (16_384, 3616), "up to the end");
    assert_eq!(logged(Write(12_288, 4096)), (12_288, 4096), "a whole block");
    v.apply_pending().unwrap();
    // The host still has the block, but the cut comes first, and a checkpoint may lie between them.
    run(&v, f, &mut Vec::new(), Size(8192), 0);
    run(&v, f, &mut Vec::new(), Size(20_000), 0);
    assert_eq!(logged(Write(9000, 3)), (8192, 4096), "after a pending cut");
}
