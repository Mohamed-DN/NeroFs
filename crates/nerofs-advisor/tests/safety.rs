// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Mohamed-DN and NeroFS contributors
// Additional permission under AGPL-3.0 section 7: NeroFS Plugin Exception 1.0 (LICENSE-EXCEPTION.md)

//! The safety rules of PERF-ADVISOR §5: refuse unsafe scratch directories, cap the bytes written,
//! clean up, never touch anything else. Plus an end-to-end run on the real `/proc` and `/sys`.

#![allow(clippy::expect_used, clippy::unwrap_used, clippy::panic, missing_docs)]

use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::time::{Duration, Instant};

use nerofs_advisor::probe::bench::fsync_bench;
use nerofs_advisor::probe::{FioMode, StoreSpec};
use nerofs_advisor::report::Report;
use nerofs_advisor::roots::Roots;
use nerofs_advisor::run::{RunOptions, run};
use nerofs_advisor::scratch::{Budget, ScratchDir};
use nerofs_advisor::thresholds::Thresholds;
use nerofs_advisor::workload::{self, WorkloadKind};
use nerofs_core::ErrorKind;

fn names(dir: &std::path::Path) -> Vec<String> {
    let mut v: Vec<String> = std::fs::read_dir(dir)
        .expect("read_dir")
        .map(|e| e.expect("entry").file_name().to_string_lossy().into_owned())
        .collect();
    v.sort();
    v
}

// ---- refusing unsafe directories ----------------------------------------------------------

#[test]
fn refuses_a_directory_that_is_not_empty_and_leaves_it_alone() {
    let t = tempfile::tempdir().expect("tempdir");
    std::fs::write(t.path().join("precious.txt"), b"keep me").expect("write");
    let err = ScratchDir::prepare("journal", t.path(), 1 << 20).expect_err("refused");
    assert_eq!(err.kind(), ErrorKind::InvalidArgument);
    assert!(err.message().contains("not empty"), "{err}");
    assert_eq!(
        std::fs::read(t.path().join("precious.txt")).expect("read"),
        b"keep me"
    );
    assert_eq!(names(t.path()), ["precious.txt"]);
}

#[test]
fn refuses_a_directory_that_holds_a_nerofs_dataset() {
    for marker in ["metadata.redb", "00000000000000000001.nerojrnl"] {
        let t = tempfile::tempdir().expect("tempdir");
        std::fs::write(t.path().join(marker), b"x").expect("write");
        let err = ScratchDir::prepare("data", t.path(), 1 << 20).expect_err("refused");
        assert!(err.message().contains("NeroFS dataset"), "{marker}: {err}");
        assert_eq!(names(t.path()), [marker]);
    }
}

#[test]
fn refuses_a_directory_inside_a_dataset_without_creating_it() {
    let t = tempfile::tempdir().expect("tempdir");
    std::fs::write(t.path().join("metadata.redb"), b"x").expect("write");
    let child = t.path().join("scratch");
    let err = ScratchDir::prepare("metadata", &child, 1 << 20).expect_err("refused");
    assert!(
        err.message()
            .contains("parent directory holds a NeroFS dataset"),
        "{err}"
    );
    assert!(!child.exists(), "a refused directory must not be created");
}

#[test]
fn a_relative_path_is_checked_against_its_real_parent() {
    // `--scratch journal=advisor` run from inside a directory that holds a journal segment: the
    // parent of a one-component relative path is empty, so it used to skip the dataset check.
    let t = tempfile::tempdir().expect("tempdir");
    std::fs::write(t.path().join("00000000000000000001.nerojrnl"), b"x").expect("write");
    let out = std::process::Command::new(env!("CARGO_BIN_EXE_nerofs-advisor"))
        .current_dir(t.path())
        .args(["run", "--scratch", "journal=advisor", "--duration", "1"])
        .output()
        .expect("run the binary");
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert_eq!(out.status.code(), Some(1), "{stderr}");
    assert!(
        stderr.contains("parent directory holds a NeroFS dataset"),
        "{stderr}"
    );
    assert!(!t.path().join("advisor").exists(), "nothing was created");
}

#[test]
fn refuses_symlinks_files_and_bad_names() {
    let t = tempfile::tempdir().expect("tempdir");
    let real = t.path().join("real");
    std::fs::create_dir(&real).expect("mkdir");
    let link = t.path().join("link");
    std::os::unix::fs::symlink(&real, &link).expect("symlink");
    assert!(
        ScratchDir::prepare("a", &link, 1 << 20)
            .expect_err("symlink")
            .message()
            .contains("symbolic link")
    );
    let file = t.path().join("file");
    std::fs::write(&file, b"x").expect("write");
    assert!(
        ScratchDir::prepare("a", &file, 1 << 20)
            .expect_err("file")
            .message()
            .contains("not a directory")
    );
    for bad in ["", "a/b", "../x", "a b", "a=b"] {
        let err = ScratchDir::prepare(bad, &real, 1 << 20).expect_err("bad name");
        assert_eq!(err.kind(), ErrorKind::InvalidArgument, "{bad:?}");
    }
    assert!(names(&real).is_empty());
}

#[test]
fn a_missing_directory_needs_an_existing_parent() {
    let t = tempfile::tempdir().expect("tempdir");
    let deep = t.path().join("no").join("such").join("dir");
    let err = ScratchDir::prepare("x", &deep, 1 << 20).expect_err("refused");
    assert_eq!(err.kind(), ErrorKind::Io);
    assert!(!t.path().join("no").exists(), "no parent chain is created");
}

// ---- cleanup ------------------------------------------------------------------------------

#[test]
fn cleanup_removes_what_was_written_and_a_directory_it_created() {
    let t = tempfile::tempdir().expect("tempdir");
    let dir = t.path().join("made-by-advisor");
    let mut s = ScratchDir::prepare("journal", &dir, 1 << 20).expect("prepare");
    std::fs::write(dir.join("a.bin"), b"x").expect("write");
    std::fs::create_dir(dir.join("sub")).expect("mkdir");
    std::fs::write(dir.join("sub").join("b.bin"), b"y").expect("write");
    s.cleanup().expect("cleanup");
    assert!(!dir.exists());
    s.cleanup().expect("cleanup twice is fine");
}

#[test]
fn cleanup_keeps_a_directory_it_did_not_create() {
    let t = tempfile::tempdir().expect("tempdir");
    let mut s = ScratchDir::prepare("journal", t.path(), 1 << 20).expect("prepare");
    std::fs::write(t.path().join("a.bin"), b"x").expect("write");
    s.cleanup().expect("cleanup");
    assert!(t.path().exists());
    assert!(names(t.path()).is_empty());
}

#[test]
fn dropping_a_scratch_dir_cleans_up_too() {
    let t = tempfile::tempdir().expect("tempdir");
    let dir = t.path().join("dropped");
    {
        let _s = ScratchDir::prepare("journal", &dir, 1 << 20).expect("prepare");
        std::fs::write(dir.join("a.bin"), b"x").expect("write");
    }
    assert!(!dir.exists());
}

// ---- the byte cap -------------------------------------------------------------------------

#[test]
fn budget_never_exceeds_its_cap_even_with_many_writers() {
    let b = Budget::new(10_000);
    assert!(b.try_reserve(10_000));
    assert!(!b.try_reserve(1));
    assert_eq!((b.used(), b.remaining(), b.cap()), (10_000, 0, 10_000));
    let shared = Budget::new(4096 * 100);
    let granted = AtomicU64::new(0);
    std::thread::scope(|s| {
        for _ in 0..8 {
            s.spawn(|| {
                while shared.try_reserve(4096) {
                    granted.fetch_add(1, Ordering::AcqRel);
                }
            });
        }
    });
    assert_eq!(
        granted.load(Ordering::Acquire),
        100,
        "exactly the cap, never more"
    );
    assert_eq!(shared.used(), 4096 * 100);
    // An absurd request must not wrap around.
    assert!(!Budget::new(10).try_reserve(u64::MAX));
}

#[test]
fn the_fsync_benchmark_stops_at_the_cap_and_removes_its_file() {
    let t = tempfile::tempdir().expect("tempdir");
    let s = ScratchDir::prepare("journal", t.path(), 4096 * 40).expect("prepare");
    let r = fsync_bench(&s, 1000).expect("bench");
    assert_eq!(
        r.iterations, 40,
        "limited by the budget, not by the requested count"
    );
    assert_eq!(s.budget().used(), 4096 * 40);
    assert!(r.p50_us <= r.p99_us && r.p99_us <= r.max_us);
    assert!(names(t.path()).is_empty(), "the benchmark file is removed");
}

#[test]
fn the_fsync_benchmark_refuses_a_budget_too_small_to_measure() {
    let t = tempfile::tempdir().expect("tempdir");
    let s = ScratchDir::prepare("journal", t.path(), 4096 * 3).expect("prepare");
    let err = fsync_bench(&s, 1000).expect_err("too few operations");
    assert_eq!(err.kind(), ErrorKind::InvalidArgument);
    assert!(names(t.path()).is_empty());
}

#[test]
fn the_workload_stops_at_the_cap_and_reports_it() {
    let t = tempfile::tempdir().expect("tempdir");
    let dir = ScratchDir::prepare("journal", t.path(), 256 * 1024).expect("prepare");
    let scratch = [dir];
    let stop = AtomicBool::new(false);
    let ready = AtomicBool::new(false);
    // `stop` stays false: the 256 KiB cap alone must terminate the workload (no random threads
    // run at this size, and `journal_thread` records `cap_hit()` and returns once the cap is hit).
    let stats =
        workload::run(&scratch, WorkloadKind::JournalMixed, 2, &ready, &stop).expect("workload");
    let st = &stats[0];
    assert!(ready.load(Ordering::Acquire));
    assert_eq!(
        st.bytes_written,
        256 * 1024,
        "writes stop exactly at the cap"
    );
    assert!(st.capped);
    let at = st
        .cap_reached_at_ms
        .expect("the report says when the cap was reached");
    assert!(at < 30_000, "the cap is hit within the window, at {at} ms");
    assert_eq!(st.journal_ops, 64);
    assert!(
        st.note.is_some(),
        "256 KiB is too small for the random file"
    );
}

#[test]
fn the_workload_writes_less_than_the_cap_and_only_inside_the_scratch_directory() {
    let t = tempfile::tempdir().expect("tempdir");
    let sibling = t.path().join("untouched");
    std::fs::create_dir(&sibling).expect("mkdir");
    std::fs::write(sibling.join("f"), b"same").expect("write");
    let mine = t.path().join("scratch");
    let dir = ScratchDir::prepare("data", &mine, 32 << 20).expect("prepare");
    let scratch = [dir];
    let stop = AtomicBool::new(false);
    let ready = AtomicBool::new(false);
    let stats = std::thread::scope(|s| {
        let h = s.spawn(|| workload::run(&scratch, WorkloadKind::CachedMixed, 2, &ready, &stop));
        // On a slow machine preparing the files alone can take longer than any fixed time: start
        // counting when the load runs and its first writes have arrived.
        let deadline = Instant::now() + Duration::from_secs(60);
        let wait = |done: &dyn Fn() -> bool| {
            while !done() && !h.is_finished() && Instant::now() < deadline {
                std::thread::sleep(Duration::from_millis(5));
            }
        };
        wait(&|| ready.load(Ordering::Acquire));
        let prepared = scratch[0].budget().used();
        wait(&|| scratch[0].budget().used() > prepared);
        std::thread::sleep(Duration::from_millis(800));
        let while_running = names(&mine);
        // Before any assertion: a panic in here would wait for the workload for ever.
        stop.store(true, Ordering::Release);
        let stats = h.join().expect("join").expect("workload");
        assert!(
            !while_running.is_empty(),
            "the workload files exist while it runs"
        );
        stats
    });
    let st = &stats[0];
    assert!(st.bytes_written <= 32 << 20);
    assert!(st.random_reads > 0 && st.journal_ops > 0);
    assert_eq!(names(&sibling), ["f"]);
    assert_eq!(std::fs::read(sibling.join("f")).expect("read"), b"same");
    let [mut dir] = scratch;
    dir.cleanup().expect("cleanup");
    assert!(!mine.exists());
}

#[test]
fn the_external_workload_writes_nothing() {
    let t = tempfile::tempdir().expect("tempdir");
    let scratch = [ScratchDir::prepare("data", t.path(), 1 << 20).expect("prepare")];
    let ready = AtomicBool::new(false);
    let stats = workload::run(
        &scratch,
        WorkloadKind::External,
        2,
        &ready,
        &AtomicBool::new(true),
    )
    .expect("run");
    assert!(stats.is_empty() && ready.load(Ordering::Acquire));
    assert!(names(t.path()).is_empty());
    assert_eq!(scratch[0].budget().used(), 0);
}

// ---- the whole run ------------------------------------------------------------------------

fn options(stores: Vec<StoreSpec>, workload: WorkloadKind) -> RunOptions {
    RunOptions {
        roots: Roots::system(),
        stores,
        max_bytes: 64 << 20,
        duration: Duration::from_secs(2),
        interval: Duration::from_secs(1),
        workload,
        threads: 1,
        fio: FioMode::Off,
        peer: None,
        fsync_iterations: 50,
        thresholds: Thresholds::default(),
        thresholds_file: false,
        label: Some("test".to_owned()),
    }
}

#[test]
fn a_run_refuses_before_writing_anything_when_one_store_is_unsafe() {
    let t = tempfile::tempdir().expect("tempdir");
    let good = t.path().join("good");
    let bad = t.path().join("bad");
    std::fs::create_dir(&bad).expect("mkdir");
    std::fs::write(bad.join("keep"), b"x").expect("write");
    let stores = vec![
        StoreSpec {
            name: "journal".to_owned(),
            path: good.clone(),
        },
        StoreSpec {
            name: "data".to_owned(),
            path: bad.clone(),
        },
    ];
    let err = run(options(stores, WorkloadKind::JournalMixed)).expect_err("refused");
    assert_eq!(err.kind(), ErrorKind::InvalidArgument);
    assert!(!good.exists(), "the good directory was not left behind");
    assert_eq!(names(&bad), ["keep"]);
}

#[test]
fn a_run_refuses_duplicate_store_names() {
    let t = tempfile::tempdir().expect("tempdir");
    let stores = vec![
        StoreSpec {
            name: "scratch".to_owned(),
            path: t.path().join("a"),
        },
        StoreSpec {
            name: "scratch".to_owned(),
            path: t.path().join("b"),
        },
    ];
    let err = run(options(stores, WorkloadKind::External)).expect_err("refused");
    assert!(err.message().contains("used twice"), "{err}");
    assert!(names(t.path()).is_empty());
}

#[test]
fn a_full_run_on_this_machine_produces_a_scrubbed_roundtrippable_report_and_cleans_up() {
    let t = tempfile::tempdir().expect("tempdir");
    let (j, d) = (t.path().join("journal"), t.path().join("data"));
    let stores = vec![
        StoreSpec {
            name: "journal".to_owned(),
            path: j.clone(),
        },
        StoreSpec {
            name: "data".to_owned(),
            path: d.clone(),
        },
    ];
    let outcome = run(options(stores, WorkloadKind::JournalMixed)).expect("run");
    assert!(outcome.warnings.is_empty(), "{:?}", outcome.warnings);
    assert!(
        !j.exists() && !d.exists() && names(t.path()).is_empty(),
        "everything written was removed"
    );
    let r = &outcome.report;
    assert_eq!((r.schema, r.run.mode.as_str()), (1, "run"));
    assert_eq!(r.probes.len(), 14, "every registered probe is listed");
    let w = r.run.workload.as_ref().expect("workload info");
    assert_eq!(w.stores.len(), 2);
    assert!(w.stores.iter().all(|s| s.bytes_written <= s.cap_bytes));
    let json = r.to_json().expect("json");
    assert!(
        !json.contains(t.path().to_str().unwrap()),
        "no scratch path in the report"
    );
    let back = Report::from_json(&json).expect("roundtrip");
    assert!(&back == r, "the report differs after a JSON roundtrip");
    assert!(
        r.findings
            .windows(2)
            .all(|p| p[0].confidence >= p[1].confidence)
    );
}
