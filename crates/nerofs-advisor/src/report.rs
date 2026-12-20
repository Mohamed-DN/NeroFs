// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Mohamed-DN and NeroFS contributors
// Additional permission under AGPL-3.0 section 7: NeroFS Plugin Exception 1.0 (LICENSE-EXCEPTION.md)

//! The report: JSON (schema 1) and Markdown, plus the scrubber that keeps host names, user names,
//! IP addresses and home paths out of anything that may be committed.

use std::fmt::Write as _;

use nerofs_core::{Error, ErrorKind, Result};
use serde::{Deserialize, Serialize};

use crate::facts::{Facts, ProbeStatus, Probed, WriteCache};
use crate::rules::{Bottleneck, Confidence, Finding, NotRecommended, Tier};
use crate::thresholds::ThresholdInfo;
use crate::workload::{StoreWorkload, WorkloadKind};

/// Version of the JSON report layout (see the crate docs).
pub const SCHEMA: u32 = 1;

/// Which tool wrote the report.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ToolInfo {
    /// `nerofs-advisor`.
    pub name: String,
    /// Crate version.
    pub version: String,
}

/// The workload of a run.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WorkloadInfo {
    /// Which workload filled the window.
    pub kind: WorkloadKind,
    /// Random-I/O threads per store (built-in workloads only).
    pub threads_per_store: u32,
    /// What the generator did per store (empty for `external`).
    pub stores: Vec<StoreWorkload>,
}

/// How the report was made.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RunInfo {
    /// `inventory` or `run`.
    pub mode: String,
    /// Optional label given with `--label`.
    pub label: Option<String>,
    /// Sampling window in seconds (`run` only).
    pub duration_secs: Option<u64>,
    /// Sampling interval in seconds (`run` only).
    pub interval_secs: Option<u64>,
    /// Store roles that were looked at.
    pub stores: Vec<String>,
    /// Byte cap per store (`run` only).
    pub max_bytes: Option<u64>,
    /// The workload (`run` only).
    pub workload: Option<WorkloadInfo>,
    /// Whether an `advisor.toml` changed thresholds.
    pub thresholds_file: bool,
}

/// The bottom line.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Verdict {
    /// Rule of the first finding, when there is one.
    pub rule: Option<String>,
    /// Its bottleneck.
    pub bottleneck: Option<Bottleneck>,
    /// Its confidence.
    pub confidence: Option<Confidence>,
    /// One sentence.
    pub summary: String,
}

/// The whole report (JSON schema 1).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Report {
    /// Schema version, [`SCHEMA`].
    pub schema: u32,
    /// The tool.
    pub tool: ToolInfo,
    /// UTC time the report was made, `YYYY-MM-DDTHH:MM:SSZ`.
    pub generated_utc: String,
    /// How it was made.
    pub run: RunInfo,
    /// The bottom line.
    pub verdict: Verdict,
    /// Findings, most certain first.
    pub findings: Vec<Finding>,
    /// Every fact; a probe that did not run is `skipped` with its reason.
    pub facts: Facts,
    /// One line per probe.
    pub probes: Vec<ProbeStatus>,
    /// Thresholds in force, with sources.
    pub thresholds: Vec<ThresholdInfo>,
    /// What the advisor never recommends.
    pub not_recommended: Vec<NotRecommended>,
}

impl Report {
    /// Builds a report; the verdict comes from the first finding.
    #[must_use]
    pub fn new(
        run: RunInfo,
        facts: Facts,
        probes: Vec<ProbeStatus>,
        thresholds: Vec<ThresholdInfo>,
        findings: Vec<Finding>,
        generated_utc: String,
    ) -> Self {
        let verdict = match findings.first() {
            Some(f) => Verdict {
                rule: Some(f.rule.clone()),
                bottleneck: Some(f.bottleneck),
                confidence: Some(f.confidence),
                summary: if findings.len() > 1 {
                    format!(
                        "{} ({} more finding(s) below.)",
                        f.summary,
                        findings.len() - 1
                    )
                } else {
                    f.summary.clone()
                },
            },
            None => Verdict {
                rule: None,
                bottleneck: None,
                confidence: None,
                summary: if run.mode == "inventory" {
                    "Inventory only: no sampling window ran, so there is no verdict.".to_owned()
                } else {
                    "No verdict: the CPU could not be sampled.".to_owned()
                },
            },
        };
        Self {
            schema: SCHEMA,
            tool: ToolInfo {
                name: "nerofs-advisor".to_owned(),
                version: env!("CARGO_PKG_VERSION").to_owned(),
            },
            generated_utc,
            run,
            verdict,
            findings,
            facts,
            probes,
            thresholds,
            not_recommended: crate::rules::not_recommended(),
        }
    }

    /// The JSON text, pretty-printed.
    ///
    /// # Errors
    ///
    /// [`ErrorKind::Io`] if serialisation fails (it does not for these types).
    pub fn to_json(&self) -> Result<String> {
        serde_json::to_string_pretty(self)
            .map_err(|e| Error::new(ErrorKind::Io, "cannot serialise the report").with_source(e))
    }

    /// Reads a report back from JSON.
    ///
    /// # Errors
    ///
    /// [`ErrorKind::Corrupt`] when the text is not a schema-1 report.
    pub fn from_json(text: &str) -> Result<Self> {
        let report: Self = serde_json::from_str(text).map_err(|e| {
            Error::new(
                ErrorKind::Corrupt,
                format!("not a nerofs-advisor report: {e}"),
            )
        })?;
        if report.schema != SCHEMA {
            return Err(Error::new(
                ErrorKind::UnsupportedFormat,
                format!(
                    "report schema {} is not supported (expected {SCHEMA})",
                    report.schema
                ),
            ));
        }
        Ok(report)
    }
}

/// `YYYY-MM-DDTHH:MM:SSZ` for seconds since the Unix epoch.
#[must_use]
pub fn utc_timestamp(epoch_secs: u64) -> String {
    let days = i64::try_from(epoch_secs / 86_400).unwrap_or(0);
    let rem = epoch_secs % 86_400;
    // Civil-from-days (proleptic Gregorian), after Howard Hinnant's algorithm.
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = doy - (153 * mp + 2) / 5 + 1;
    let month = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = yoe + era * 400 + i64::from(month <= 2);
    format!(
        "{year:04}-{month:02}-{day:02}T{:02}:{:02}:{:02}Z",
        rem / 3600,
        rem % 3600 / 60,
        rem % 60
    )
}

/// The only project word a user or host name may equal without being scrubbed: the lab user is
/// called `nerofs`, which is public already and would otherwise mangle `nerofs-advisor`.
const PROJECT_WORD: &str = "nerofs";

fn is_word_byte(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b == b'_'
}

/// The names worth substituting: at least 3 characters (shorter ones are too ambiguous, as in
/// `tools/bench/scrub.sh`) and not the project word.
fn scrub_names<'a>(host: Option<&'a str>, user: Option<&'a str>) -> Vec<(&'a str, &'static str)> {
    [(host, "<host>"), (user, "<user>")]
        .into_iter()
        .filter_map(|(n, label)| {
            n.filter(|n| n.len() >= 3 && !n.eq_ignore_ascii_case(PROJECT_WORD))
                .map(|n| (n, label))
        })
        .collect()
}

/// Byte offsets of every whole-word occurrence of `name` in `text` (a word is delimited by
/// anything but letters, digits and `_`).
fn word_matches(text: &str, name: &str) -> Vec<usize> {
    let bytes = text.as_bytes();
    text.match_indices(name)
        .map(|(i, _)| i)
        .filter(|&i| {
            let before_ok = i == 0 || !bytes.get(i - 1).is_some_and(|b| is_word_byte(*b));
            let after_ok = !bytes.get(i + name.len()).is_some_and(|b| is_word_byte(*b));
            // `<user>` and `<host>` are the labels themselves, never a leftover.
            let is_label = i > 0
                && bytes.get(i - 1) == Some(&b'<')
                && bytes.get(i + name.len()) == Some(&b'>');
            before_ok && after_ok && !is_label
        })
        .collect()
}

fn replace_words(text: &str, name: &str, label: &str) -> String {
    let mut out = String::with_capacity(text.len());
    let mut last = 0;
    for i in word_matches(text, name) {
        out.push_str(text.get(last..i).unwrap_or(""));
        out.push_str(label);
        last = i + name.len();
    }
    out.push_str(text.get(last..).unwrap_or(""));
    out
}

/// Replaces what must never be committed in a text value: the host name and the user name (whole
/// words only), home paths and IPv4 addresses. Names shorter than 3 characters are not
/// substituted (too ambiguous), and the project word `nerofs` is public, so it is kept.
///
/// For JSON use [`scrub_json`], which leaves the keys alone.
#[must_use]
pub fn scrub_text(text: &str, host: Option<&str>, user: Option<&str>) -> String {
    let mut out = text.to_owned();
    for (name, label) in scrub_names(host, user) {
        out = replace_words(&out, name, label);
    }
    out = scrub_home_paths(&out);
    scrub_ipv4(&out)
}

/// What is still in `text` that [`scrub_text`] should have removed: a whole-word host or user
/// name, a `/home/<name>` path, or an IPv4 address. Empty when the text is clean.
#[must_use]
pub fn scrub_leftovers(text: &str, host: Option<&str>, user: Option<&str>) -> Vec<String> {
    let mut left = Vec::new();
    for (name, label) in scrub_names(host, user) {
        if !word_matches(text, name).is_empty() {
            left.push(format!("a {label} name"));
        }
    }
    if scrub_home_paths(text) != text {
        left.push("a home path".to_owned());
    }
    if scrub_ipv4(text) != text {
        left.push("an IPv4 address".to_owned());
    }
    left
}

/// Applies `f` to the unescaped text of a JSON string and escapes the result again, so a
/// replacement can never split an escape sequence (a newline escape followed by a name starting
/// with `n`). A
/// string that does not unescape is passed through untouched.
fn map_escaped(inner: &str, f: &mut impl FnMut(&str) -> String) -> String {
    let Ok(plain) = serde_json::from_str::<String>(&format!("\"{inner}\"")) else {
        return inner.to_owned();
    };
    let changed = f(&plain);
    if changed == plain {
        // Nothing replaced: keep the original spelling of the escapes.
        return inner.to_owned();
    }
    let quoted = serde_json::to_string(&changed).unwrap_or_default();
    quoted
        .strip_prefix('"')
        .and_then(|q| q.strip_suffix('"'))
        .unwrap_or(inner)
        .to_owned()
}

/// Applies `f` to every JSON string literal that is a value, never to an object key (a string
/// followed by `:`), and returns the rewritten text. Layout, key order and everything outside
/// string values are untouched, so the result parses exactly as the input did.
fn map_json_values(json: &str, mut f: impl FnMut(&str) -> String) -> String {
    let bytes = json.as_bytes();
    let mut out = String::with_capacity(json.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes.get(i) != Some(&b'"') {
            let ch_len = json
                .get(i..)
                .and_then(|s| s.chars().next())
                .map_or(1, char::len_utf8);
            out.push_str(json.get(i..i + ch_len).unwrap_or(""));
            i += ch_len;
            continue;
        }
        // A string literal: find its closing quote (a backslash escapes the next byte).
        let start = i + 1;
        let mut j = start;
        while j < bytes.len() && bytes.get(j) != Some(&b'"') {
            j += if bytes.get(j) == Some(&b'\\') { 2 } else { 1 };
        }
        let end = j.min(bytes.len());
        let inner = json.get(start..end).unwrap_or("");
        let after = json.get((end + 1).min(json.len())..).unwrap_or("");
        let is_key = after.trim_start().starts_with(':');
        out.push('"');
        if is_key {
            out.push_str(inner);
        } else {
            out.push_str(&map_escaped(inner, &mut f));
        }
        if end < bytes.len() {
            out.push('"');
        }
        i = end + 1;
    }
    out
}

/// [`scrub_text`] for a JSON document: only string values are scrubbed, never the keys, so a
/// host called `storage` cannot rename a field and the report still reads back.
#[must_use]
pub fn scrub_json(json: &str, host: Option<&str>, user: Option<&str>) -> String {
    map_json_values(json, |v| scrub_text(v, host, user))
}

/// [`scrub_leftovers`] over the string values of a JSON document.
#[must_use]
pub fn scrub_json_leftovers(json: &str, host: Option<&str>, user: Option<&str>) -> Vec<String> {
    let mut left = Vec::new();
    let _ = map_json_values(json, |v| {
        left.extend(scrub_leftovers(v, host, user));
        String::new()
    });
    left.sort();
    left.dedup();
    left
}

fn scrub_home_paths(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    let mut rest = text;
    while let Some(i) = rest.find("/home/") {
        let (head, tail) = rest.split_at(i + "/home/".len());
        out.push_str(head);
        let end = tail
            .find(|c: char| !(c.is_ascii_alphanumeric() || matches!(c, '_' | '-' | '.')))
            .unwrap_or(tail.len());
        if end > 0 {
            out.push_str("<user>");
        }
        rest = tail.get(end..).unwrap_or("");
    }
    out.push_str(rest);
    out
}

fn scrub_ipv4(text: &str) -> String {
    let bytes = text.as_bytes();
    let mut out = String::with_capacity(text.len());
    let mut i = 0;
    while i < bytes.len() {
        let at_start = bytes.get(i).is_some_and(u8::is_ascii_digit)
            && (i == 0
                || !bytes
                    .get(i - 1)
                    .is_some_and(|b| b.is_ascii_digit() || *b == b'.'));
        if at_start && let Some(len) = ipv4_len(bytes.get(i..).unwrap_or_default()) {
            out.push_str("<ip>");
            i += len;
            continue;
        }
        // Copy one whole character (UTF-8 safe).
        let ch_len = text
            .get(i..)
            .and_then(|s| s.chars().next())
            .map_or(1, char::len_utf8);
        out.push_str(text.get(i..i + ch_len).unwrap_or(""));
        i += ch_len;
    }
    out
}

/// Length of a dotted quad at the start of `b`, when one is there and is not part of a longer
/// number list.
fn ipv4_len(b: &[u8]) -> Option<usize> {
    let mut pos = 0;
    for part in 0..4 {
        let digits = b
            .get(pos..)?
            .iter()
            .take_while(|c| c.is_ascii_digit())
            .count();
        if digits == 0 || digits > 3 {
            return None;
        }
        pos += digits;
        if part < 3 {
            if b.get(pos) != Some(&b'.') {
                return None;
            }
            pos += 1;
        }
    }
    let followed_by_more = b.get(pos).is_some_and(u8::is_ascii_digit)
        || (b.get(pos) == Some(&b'.') && b.get(pos + 1).is_some_and(u8::is_ascii_digit));
    (!followed_by_more).then_some(pos)
}

fn tier_label(t: Tier) -> &'static str {
    match t {
        Tier::T0 => "T0 configuration / client",
        Tier::T1 => "T1 NeroFS feature",
        Tier::T2 => "T2 VM resize",
        Tier::T3 => "T3 hardware",
        Tier::T4 => "T4 host migration",
    }
}

fn f1(v: f64) -> String {
    format!("{v:.1}")
}

fn skipped_note<T>(p: &Probed<T>) -> Option<&str> {
    match p {
        Probed::Skipped { reason } => Some(reason.as_str()),
        Probed::Ok(_) => None,
    }
}

/// Renders the report as Markdown.
#[must_use]
pub fn render_markdown(r: &Report) -> String {
    let mut s = String::new();
    let _ = writeln!(s, "# NeroFS bottleneck advisor report\n");
    let _ = writeln!(
        s,
        "Generated {} by {} {} (schema {}). Mode: {}{}.\n",
        r.generated_utc,
        r.tool.name,
        r.tool.version,
        r.schema,
        r.run.mode,
        r.run
            .label
            .as_ref()
            .map_or(String::new(), |l| format!(", label {l}"))
    );
    let _ = writeln!(s, "## Verdict\n");
    match (
        &r.verdict.bottleneck,
        &r.verdict.confidence,
        &r.verdict.rule,
    ) {
        (Some(b), Some(c), Some(rule)) => {
            let _ = writeln!(
                s,
                "**{b:?}** (rule `{rule}`, confidence {c:?}). {}\n",
                r.verdict.summary
            );
        }
        _ => {
            let _ = writeln!(s, "{}\n", r.verdict.summary);
        }
    }
    if let Some(w) = &r.run.workload {
        let _ = writeln!(
            s,
            "Window: {} s at {} s intervals. Workload: `{}`{}.\n",
            r.run.duration_secs.unwrap_or(0),
            r.run.interval_secs.unwrap_or(0),
            w.kind.name(),
            if w.kind == WorkloadKind::External {
                " (real clients; the advisor only sampled)".to_owned()
            } else {
                format!(" ({} random thread(s) per store)", w.threads_per_store)
            }
        );
        for st in &w.stores {
            let _ = writeln!(
                s,
                "- store `{}`: {} journal fsyncs, {} random reads, {} random writes, {} of {} bytes written{}{}",
                st.store,
                st.journal_ops,
                st.random_reads,
                st.random_writes,
                st.bytes_written,
                st.cap_bytes,
                if st.capped {
                    match st.cap_reached_at_ms {
                        Some(ms) => format!(
                            " (cap reached {} s into the load, writers stopped; the rest of the window did not match the named workload)",
                            f1(ms as f64 / 1000.0)
                        ),
                        None => " (cap reached, writers stopped)".to_owned(),
                    }
                } else {
                    String::new()
                },
                st.note
                    .as_ref()
                    .map_or(String::new(), |n| format!(" ({n})"))
            );
        }
        let _ = writeln!(s);
    }

    let _ = writeln!(s, "## Findings\n");
    if r.findings.is_empty() {
        let _ = writeln!(s, "None.\n");
    }
    for f in &r.findings {
        let _ = writeln!(
            s,
            "### `{}`{} - {:?}, confidence {:?}\n\n{}\n",
            f.rule,
            f.subject
                .as_ref()
                .map_or(String::new(), |x| format!(" on `{x}`")),
            f.bottleneck,
            f.confidence,
            f.summary
        );
        if !f.evidence.is_empty() {
            let _ = writeln!(
                s,
                "| Evidence | Value | Threshold | Crossed |\n|---|---|---|---|"
            );
            for e in &f.evidence {
                let _ = writeln!(
                    s,
                    "| {} | {} | {} | {} |",
                    e.fact,
                    e.value,
                    e.threshold.as_deref().unwrap_or("-"),
                    if e.crossed { "yes" } else { "no" }
                );
            }
            let _ = writeln!(s);
        }
        let _ = writeln!(s, "Recommendations, cheapest first:\n");
        for (i, rec) in f.recommendations.iter().enumerate() {
            let _ = writeln!(
                s,
                "{}. **{}**: {}\n   - Expected gain: {}\n   - Durability risk: {}\n   - Research: {}",
                i + 1,
                tier_label(rec.tier),
                rec.action,
                rec.expected_gain,
                rec.durability_risk,
                rec.research
            );
            for c in &rec.commands {
                let _ = writeln!(s, "   - Operator command (not run by the advisor): `{c}`");
            }
        }
        let _ = writeln!(s);
    }

    let _ = writeln!(s, "## Measurements\n");
    render_facts(&mut s, &r.facts);

    let _ = writeln!(s, "## Probes\n\n| Probe | Status | Reason |\n|---|---|---|");
    for p in &r.probes {
        let _ = writeln!(
            s,
            "| {} | {} | {} |",
            p.probe,
            p.status,
            p.reason.as_deref().unwrap_or("")
        );
    }

    let _ = writeln!(
        s,
        "\n## Thresholds in force\n\n| Key | Value | Source | Overridden |\n|---|---|---|---|"
    );
    for t in &r.thresholds {
        let _ = writeln!(
            s,
            "| {} | {} | {} | {} |",
            t.key,
            f1(t.value),
            t.source,
            if t.overridden { "yes" } else { "no" }
        );
    }

    let _ = writeln!(s, "\n## Not recommended\n");
    for n in &r.not_recommended {
        let _ = writeln!(s, "- **{}**: {} (research {})", n.what, n.why, n.research);
    }
    s
}

fn render_facts(s: &mut String, f: &Facts) {
    if let Some(c) = f.cpu.get() {
        let _ = writeln!(
            s,
            "- CPU: {} x {} ({:?}), notable flags: {}; hardware CRC32C: {}; NUMA nodes: {}",
            c.logical_cpus,
            c.model,
            c.arch,
            c.notable_flags.join(" "),
            c.hardware_crc32c
                .map_or("unknown".to_owned(), |b| b.to_string()),
            c.numa_nodes.map_or("unknown".to_owned(), |n| n.to_string())
        );
    }
    if let Some(m) = f.memory.get() {
        let _ = writeln!(
            s,
            "- Memory: {} MiB total, {} MiB available",
            m.total_kib / 1024,
            m.available_kib
                .map_or("unknown".to_owned(), |a| (a / 1024).to_string())
        );
    }
    if let Some(p) = f.platform.get() {
        let _ = writeln!(
            s,
            "- Platform: kernel {}, io_uring {:?}, virtualised {}, vendor {}",
            p.kernel,
            p.io_uring,
            p.virtualised
                .map_or("unknown".to_owned(), |b| b.to_string()),
            p.vendor.as_deref().unwrap_or("unknown")
        );
    }
    if let Some(devs) = f.storage.get() {
        for d in devs {
            let _ = writeln!(
                s,
                "- Storage {}: `{}` ({:?}, disk `{}`), scheduler {}, write cache {}, fs {}, free {} MiB{}",
                d.store
                    .as_deref()
                    .map_or(String::new(), |x| format!("store `{x}`")),
                d.device,
                d.kind,
                d.disk,
                d.scheduler.as_deref().unwrap_or("unknown"),
                match d.write_cache {
                    Some(WriteCache::WriteBack) => "write back (volatile)",
                    Some(WriteCache::WriteThrough) => "write through",
                    None => "unknown",
                },
                d.fs_type.as_deref().unwrap_or("-"),
                d.free_bytes
                    .map_or("-".to_owned(), |b| (b >> 20).to_string()),
                d.note.as_ref().map_or(String::new(), |n| format!(" ({n})")),
            );
        }
    }
    if let Some(nics) = f.network.get() {
        for n in nics.iter().filter(|n| !n.loopback) {
            let _ = writeln!(
                s,
                "- NIC `{}`: speed {} Mbit/s, MTU {}, queues rx {} tx {}, driver {}",
                n.name,
                n.speed_mbit.map_or("unknown".to_owned(), |v| v.to_string()),
                n.mtu.map_or("unknown".to_owned(), |v| v.to_string()),
                n.rx_queues,
                n.tx_queues,
                n.driver.as_deref().unwrap_or("unknown")
            );
        }
    }
    let _ = writeln!(s);
    if let Some(c) = f.cpu_sample.get() {
        let _ = writeln!(
            s,
            "CPU over {} s ({} vCPUs): user {}%, system {}%, iowait {}%, steal {}%, idle {}%.\n",
            f1(c.window_secs),
            c.vcpus,
            f1(c.user_pct),
            f1(c.system_pct),
            f1(c.iowait_pct),
            f1(c.steal_pct),
            f1(c.idle_pct)
        );
        let n = c.per_cpu_ids.len();
        if n > 0 && c.per_cpu_user_pct.len() == n && c.per_cpu_system_pct.len() == n {
            let _ = writeln!(s, "| CPU | user | system |\n|---|---|---|");
            for ((id, u), sy) in c
                .per_cpu_ids
                .iter()
                .zip(&c.per_cpu_user_pct)
                .zip(&c.per_cpu_system_pct)
            {
                let _ = writeln!(s, "| {id} | {}% | {}% |", f1(*u), f1(*sy));
            }
            let _ = writeln!(s);
        }
    }
    if let Some(p) = f.pressure.get() {
        for (name, r) in [("cpu", &p.cpu), ("memory", &p.memory), ("io", &p.io)] {
            if let Some(r) = r {
                let _ = writeln!(
                    s,
                    "- PSI {name}: some avg10 mean {}% (max {}%), some over window {}%{}",
                    f1(r.some_avg10_mean),
                    f1(r.some_avg10_max),
                    f1(r.some_window_pct),
                    r.full_avg10_mean
                        .map_or(String::new(), |x| format!(", full avg10 mean {}%", f1(x)))
                );
            }
        }
        let _ = writeln!(s);
    }
    if let Some(rows) = f.disk_sample.get() {
        let _ = writeln!(
            s,
            "| Device | Stores | util % | r await ms | w await ms | queue | read IOPS | write IOPS | read MB/s | write MB/s |\n|---|---|---|---|---|---|---|---|---|---|"
        );
        for d in rows {
            let _ = writeln!(
                s,
                "| {} | {} | {} | {} | {} | {} | {} | {} | {} | {} |",
                d.device,
                d.stores.join(", "),
                f1(d.util_pct),
                d.r_await_ms.map_or("-".to_owned(), f1),
                d.w_await_ms.map_or("-".to_owned(), f1),
                f1(d.aqu_sz),
                f1(d.read_iops),
                f1(d.write_iops),
                f1(d.read_mb_s),
                f1(d.write_mb_s)
            );
        }
        let _ = writeln!(s);
    }
    if let Some(rows) = f.fsync.get() {
        let _ = writeln!(
            s,
            "| Store | fsync p50 us | p95 us | p99 us | p99.9 us | max us | ops/s | iterations |\n|---|---|---|---|---|---|---|---|"
        );
        for r in rows {
            let _ = writeln!(
                s,
                "| {} | {} | {} | {} | {} | {} | {} | {} |",
                r.store,
                f1(r.p50_us),
                r.p95_us.map_or_else(|| "-".to_owned(), f1),
                f1(r.p99_us),
                r.p999_us.map_or_else(|| "-".to_owned(), f1),
                f1(r.max_us),
                f1(r.ops_per_s),
                r.iterations
            );
        }
        let _ = writeln!(s);
    }
    if let Some(c) = f.checksum.get() {
        let _ = writeln!(s, "- CRC32C on one core: {} MB/s\n", f1(c.mb_per_s));
    }
    if let Some(m) = f.memory_sample.get() {
        let _ = writeln!(
            s,
            "- Memory sample: major faults {}/s (halves {} and {}), lowest available {}%\n",
            f1(m.majfault_per_s),
            f1(m.majfault_per_s_first_half),
            f1(m.majfault_per_s_second_half),
            m.available_pct_min.map_or("unknown".to_owned(), f1)
        );
    }
    if let Some(n) = f.network_sample.get() {
        for nic in &n.nics {
            let _ = writeln!(
                s,
                "- Network `{}`: rx {} Mbit/s, tx {} Mbit/s, drops {}/s",
                nic.name,
                f1(nic.rx_mbit_s),
                f1(nic.tx_mbit_s),
                f1(nic.drops_per_s)
            );
        }
        let _ = writeln!(s);
    }
    if let Some(rows) = f.fio.get() {
        for r in rows {
            let _ = writeln!(
                s,
                "- fio {} / {}: {} IOPS, {} MB/s",
                r.store,
                r.job,
                f1(r.iops),
                f1(r.bw_mb_s)
            );
        }
        let _ = writeln!(s);
    }
    for (name, note) in [
        ("bench.fio", skipped_note(&f.fio)),
        ("bench.network", skipped_note(&f.iperf)),
    ] {
        if let Some(n) = note {
            let _ = writeln!(s, "- {name} skipped: {n}");
        }
    }
    let _ = writeln!(s);
}
