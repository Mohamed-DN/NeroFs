// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Mohamed-DN and NeroFS contributors
// Additional permission under AGPL-3.0 section 7: NeroFS Plugin Exception 1.0 (LICENSE-EXCEPTION.md)

//! Command line, thresholds file, report format, scrubber and the optional-tool parsers.

#![allow(clippy::expect_used, clippy::unwrap_used, clippy::panic, missing_docs)]

use std::path::PathBuf;

use nerofs_advisor::cli::{Command, parse, parse_size};
use nerofs_advisor::facts::Facts;
use nerofs_advisor::probe::external::{parse_fio_json, parse_iperf_json, valid_peer};
use nerofs_advisor::report::{Report, SCHEMA, render_markdown, scrub_text, utc_timestamp};
use nerofs_advisor::roots::Roots;
use nerofs_advisor::run::inventory;
use nerofs_advisor::thresholds::Thresholds;
use nerofs_advisor::workload::WorkloadKind;
use nerofs_core::ErrorKind;

fn args(line: &str) -> Vec<String> {
    line.split_whitespace().map(str::to_owned).collect()
}

// ---- command line -------------------------------------------------------------------------

#[test]
fn help_version_and_errors() {
    assert_eq!(parse(args("--help")), Ok(Command::Help));
    assert_eq!(parse(args("-V")), Ok(Command::Version));
    assert!(parse(Vec::new()).is_err());
    assert!(parse(args("frobnicate")).unwrap_err().contains("unknown"));
    assert!(parse(args("run")).unwrap_err().contains("--scratch"));
    assert!(parse(args("report")).unwrap_err().contains("FILE"));
    assert!(parse(args("run --scratch /x --bogus")).is_err());
    assert!(
        parse(args("inventory --scratch /x")).is_err(),
        "--scratch is not an inventory option"
    );
    assert!(
        parse(args("run --scratch"))
            .unwrap_err()
            .contains("requires a value")
    );
}

#[test]
fn run_defaults_and_options() {
    let Ok(Command::Run(r)) = parse(args("run --scratch /x")) else {
        panic!("run")
    };
    assert_eq!(
        (r.duration, r.interval, r.threads, r.max_bytes),
        (60, 1, 2, 1 << 30)
    );
    assert_eq!(r.workload, WorkloadKind::External);
    assert_eq!(r.scratch, [("scratch".to_owned(), PathBuf::from("/x"))]);
    assert!(!r.quick && !r.no_fio && r.peer.is_none() && r.thresholds.is_none());

    let line = "run --scratch journal=/j --scratch data=/d --duration 30 --interval 5 --workload journal-mixed \
                --workload-threads 4 --max-bytes 512MiB --thresholds t.toml --fsync-iterations 100 --quick \
                --no-fio --peer host:5201 --out o --json --label x";
    let Ok(Command::Run(r)) = parse(args(line)) else {
        panic!("run")
    };
    assert_eq!(r.scratch.len(), 2);
    assert_eq!(r.scratch[0], ("journal".to_owned(), PathBuf::from("/j")));
    assert_eq!(
        (r.duration, r.interval, r.threads, r.max_bytes),
        (30, 5, 4, 512 << 20)
    );
    assert_eq!(r.workload, WorkloadKind::JournalMixed);
    assert_eq!(r.thresholds, Some(PathBuf::from("t.toml")));
    assert_eq!((r.fsync_iterations, r.quick, r.no_fio), (100, true, true));
    assert_eq!(r.peer.as_deref(), Some("host:5201"));
    assert_eq!(
        (r.output.json, r.output.out, r.output.label),
        (true, Some(PathBuf::from("o")), Some("x".to_owned()))
    );
}

#[test]
fn run_rejects_bad_values() {
    for bad in [
        "run --scratch /x --duration 0",
        "run --scratch /x --duration 99999",
        "run --scratch /x --duration abc",
        "run --scratch /x --duration 5 --interval 10",
        "run --scratch /x --workload nope",
        "run --scratch /x --workload-threads 0",
        "run --scratch /x --max-bytes 10",
        "run --scratch /x --max-bytes 5TB",
        "run --scratch /x --fsync-iterations 3",
    ] {
        assert!(parse(args(bad)).is_err(), "{bad}");
    }
}

#[test]
fn inventory_and_report_arguments() {
    let Ok(Command::Inventory(i)) =
        parse(args("inventory --store journal=/j --store /plain --json"))
    else {
        panic!("inventory")
    };
    assert_eq!(i.stores[0], ("journal".to_owned(), PathBuf::from("/j")));
    assert_eq!(i.stores[1], ("scratch".to_owned(), PathBuf::from("/plain")));
    assert!(i.output.json);
    assert_eq!(
        parse(args("report r.json")),
        Ok(Command::Report(nerofs_advisor::cli::ReportArgs {
            file: PathBuf::from("r.json")
        }))
    );
    assert!(parse(args("report a b")).is_err());
}

#[test]
fn a_path_with_an_equals_sign_is_not_taken_for_a_name() {
    let Ok(Command::Inventory(i)) = parse(args("inventory --store /tmp/a=b")) else {
        panic!("inventory")
    };
    assert_eq!(
        i.stores[0],
        ("scratch".to_owned(), PathBuf::from("/tmp/a=b"))
    );
}

#[test]
fn sizes() {
    assert_eq!(parse_size("4096"), Ok(4096));
    assert_eq!(parse_size("1GiB"), Ok(1 << 30));
    assert_eq!(parse_size("512m"), Ok(512 << 20));
    assert_eq!(parse_size("64KiB"), Ok(64 << 10));
    assert!(parse_size("").is_err() && parse_size("GiB").is_err() && parse_size("1TB").is_err());
    assert!(parse_size("99999999999999999999").is_err());
    assert!(parse_size("18446744073709551615G").is_err());
}

// ---- thresholds ---------------------------------------------------------------------------

#[test]
fn defaults_are_the_design_values_and_every_one_has_a_source() {
    let t = Thresholds::default();
    assert_eq!(
        (t.steal_pct, t.cpu_psi_some_pct, t.cpu_busy_pct),
        (10.0, 20.0, 85.0)
    );
    assert_eq!(
        (t.memory_psi_some_pct, t.memory_available_pct),
        (10.0, 10.0)
    );
    assert_eq!(
        (
            t.fsync_p99_ms,
            t.disk_util_pct,
            t.disk_queue,
            t.io_psi_full_pct
        ),
        (2.0, 90.0, 4.0, 10.0)
    );
    assert_eq!(t.net_util_pct, 80.0);
    let table = t.table();
    let mut keys: Vec<&str> = table.iter().map(|i| i.key.as_str()).collect();
    keys.sort_unstable();
    keys.dedup();
    assert_eq!(keys.len(), table.len(), "keys are unique");
    for i in &table {
        assert!(!i.overridden);
        assert!(
            i.source.contains("heuristic")
                || i.source.contains("research")
                || i.source.contains("PERF-ADVISOR"),
            "{}: {}",
            i.key,
            i.source
        );
    }
}

#[test]
fn a_thresholds_file_overrides_and_marks_what_it_changed() {
    let t = Thresholds::from_toml("steal_pct = 5\nfsync_p99_ms = 1.5\n").expect("valid");
    assert_eq!(
        (t.steal_pct, t.fsync_p99_ms, t.cpu_busy_pct),
        (5.0, 1.5, 85.0)
    );
    let changed: Vec<String> = t
        .table()
        .into_iter()
        .filter(|i| i.overridden)
        .map(|i| i.key)
        .collect();
    assert_eq!(changed, ["steal_pct", "fsync_p99_ms"]);
    assert_eq!(
        Thresholds::from_toml("").expect("empty file is fine"),
        Thresholds::default()
    );
}

#[test]
fn a_thresholds_file_rejects_unknown_keys_bad_values_and_bad_toml() {
    for bad in [
        "stael_pct = 5",
        "steal_pct = -1",
        "steal_pct = \"ten\"",
        "steal_pct = ",
        "[section]\nsteal_pct = 1",
    ] {
        let err = Thresholds::from_toml(bad).expect_err(bad);
        assert_eq!(err.kind(), ErrorKind::InvalidConfig, "{bad}");
    }
    assert!(Thresholds::from_toml("steal_pct = inf").is_err());
}

// ---- report -------------------------------------------------------------------------------

fn lab_inventory() -> Report {
    // The inventory of an empty tree: every probe skipped, so the report shape is easy to check.
    let dir = tempfile::tempdir().expect("tempdir");
    inventory(
        Roots::under(dir.path()),
        Vec::new(),
        &Thresholds::default(),
        Some("lbl".to_owned()),
    )
}

#[test]
fn report_json_shape_and_roundtrip() {
    let r = lab_inventory();
    assert_eq!(r.schema, SCHEMA);
    let json = r.to_json().expect("json");
    let value: serde_json::Value = serde_json::from_str(&json).expect("valid json");
    assert_eq!(value["schema"], 1);
    assert_eq!(value["tool"]["name"], "nerofs-advisor");
    assert_eq!(value["run"]["mode"], "inventory");
    assert_eq!(value["run"]["label"], "lbl");
    assert!(
        value["facts"]["cpu"]["skipped"]["reason"].is_string(),
        "{}",
        value["facts"]["cpu"]
    );
    assert!(value["findings"].as_array().expect("findings").is_empty());
    assert!(value["verdict"]["rule"].is_null());
    assert_eq!(value["probes"].as_array().expect("probes").len(), 14);
    assert!(value["not_recommended"].as_array().expect("list").len() >= 5);
    assert!(
        Report::from_json(&json).expect("roundtrip") == r,
        "roundtrip"
    );
}

#[test]
fn report_rejects_garbage_and_other_schemas() {
    assert_eq!(
        Report::from_json("{}").expect_err("garbage").kind(),
        ErrorKind::Corrupt
    );
    assert_eq!(
        Report::from_json("not json").expect_err("garbage").kind(),
        ErrorKind::Corrupt
    );
    let json =
        lab_inventory()
            .to_json()
            .expect("json")
            .replacen("\"schema\": 1", "\"schema\": 2", 1);
    assert_eq!(
        Report::from_json(&json).expect_err("schema 2").kind(),
        ErrorKind::UnsupportedFormat
    );
}

#[test]
fn facts_serialise_as_ok_or_skipped() {
    let json = serde_json::to_value(Facts::default()).expect("json");
    assert_eq!(json["cpu"]["skipped"]["reason"], "not run");
}

#[test]
fn markdown_shows_verdict_probes_thresholds_and_the_not_recommended_list() {
    let md = render_markdown(&lab_inventory());
    for needle in [
        "# NeroFS bottleneck advisor report",
        "## Verdict",
        "Inventory only",
        "## Probes",
        "inventory.cpu | skipped",
        "## Thresholds in force",
        "steal_pct",
        "## Not recommended",
        "Write-back cache",
    ] {
        assert!(md.contains(needle), "missing {needle:?}");
    }
}

#[test]
fn timestamps() {
    assert_eq!(utc_timestamp(0), "1970-01-01T00:00:00Z");
    assert_eq!(utc_timestamp(1_000_000_000), "2001-09-09T01:46:40Z");
    assert_eq!(utc_timestamp(1_700_000_000), "2023-11-14T22:13:20Z");
    assert_eq!(
        utc_timestamp(1_709_164_800),
        "2024-02-29T00:00:00Z",
        "leap day"
    );
}

#[test]
fn scrubber_removes_names_ips_and_home_paths_but_not_version_numbers() {
    let text = "host=alpha-box user=jdoe at 192.168.10.7 and 10.0.0.1:5201, /home/jdoe/x, kernel 6.12.118+deb13, 1.2.3, 999.1.1.1.1";
    let out = scrub_text(text, Some("alpha-box"), Some("jdoe"));
    assert!(!out.contains("alpha-box") && !out.contains("jdoe"), "{out}");
    assert!(
        !out.contains("192.168") && !out.contains("10.0.0.1"),
        "{out}"
    );
    assert!(
        out.contains("<host>") && out.contains("<user>") && out.contains("<ip>"),
        "{out}"
    );
    assert!(out.contains("/home/<user>/x"), "{out}");
    assert!(
        out.contains("6.12.118+deb13") && out.contains("1.2.3"),
        "{out}"
    );
    assert!(
        out.contains("999.1.1.1.1"),
        "five numbers are not an address: {out}"
    );
}

#[test]
fn scrubber_does_not_substitute_short_names_or_the_project_name() {
    assert_eq!(
        scrub_text("ab and root", Some("ab"), Some("ro")),
        "ab and root"
    );
    // A user called `nerofs` (the lab VM) must not turn the tool name into `<user>-advisor`.
    assert_eq!(
        scrub_text("nerofs-advisor 0.0.0", Some("nerofs"), Some("nerofs")),
        "nerofs-advisor 0.0.0"
    );
    assert_eq!(scrub_text("été 1.2.3.4", None, None), "été <ip>");
}

// ---- optional tools: parsers (UNVERIFIED shapes, see the module docs) -----------------------

#[test]
fn fio_json() {
    let ok = r#"{"jobs":[{"jobname":"x","read":{"iops":1234.5,"bw_bytes":5057536,"clat_ns":{"percentile":{"99.000000":2500000}}},"write":{"iops":0.0,"bw_bytes":0}}]}"#;
    let r = parse_fio_json("data", "rand-read-4k", ok).expect("parse");
    assert_eq!((r.store.as_str(), r.job.as_str()), ("data", "rand-read-4k"));
    assert!((r.iops - 1234.5).abs() < 1e-9 && (r.bw_mb_s - 5.057_536).abs() < 1e-9);
    assert_eq!(r.clat_p99_us, Some(2500.0));
    // Older fio: only `bw` in KiB/s and no percentiles; write side picked for a write job.
    let old = r#"{"jobs":[{"read":{"iops":1.0,"bw":1},"write":{"iops":10.0,"bw":2048}}]}"#;
    let w = parse_fio_json("data", "seq-write-1m", old).expect("parse");
    assert!((w.bw_mb_s - 2.097_152).abs() < 1e-9 && w.clat_p99_us.is_none());
    for bad in [
        "",
        "{}",
        r#"{"jobs":[]}"#,
        r#"{"jobs":[{"read":{"iops":1.0}}]}"#,
    ] {
        assert_eq!(
            parse_fio_json("s", "rand-read-4k", bad)
                .expect_err(bad)
                .kind(),
            ErrorKind::Corrupt
        );
    }
}

#[test]
fn iperf_json() {
    let ok = r#"{"end":{"sum_sent":{"bits_per_second":9.4e9,"retransmits":42,"seconds":5.0},"sum_received":{"bits_per_second":9.39e9}}}"#;
    let r = parse_iperf_json(ok).expect("parse");
    assert!((r.mbit_s - 9390.0).abs() < 1e-6 && r.retransmits == 42 && r.secs == 5.0);
    let udp_less = r#"{"end":{"sum_sent":{"bits_per_second":1e9}}}"#;
    let r = parse_iperf_json(udp_less).expect("parse");
    assert_eq!((r.mbit_s, r.retransmits), (1000.0, 0));
    for bad in ["", "{}", r#"{"end":{}}"#] {
        assert_eq!(
            parse_iperf_json(bad).expect_err(bad).kind(),
            ErrorKind::Corrupt
        );
    }
}

#[test]
fn peer_is_never_an_option_or_a_command() {
    for ok in ["host", "host.example", "10.0.0.1:5201", "[::1]:5201", "a-b"] {
        assert!(valid_peer(ok), "{ok}");
    }
    for bad in ["", "-c", "--json", "a b", "a;b", "$(x)", "a/b", "a`b`"] {
        assert!(!valid_peer(bad), "{bad:?}");
    }
}
