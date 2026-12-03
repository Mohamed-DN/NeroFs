# WP-1.1 — Core types: ids, errors, determinism seams, config, durability, observability

- Phase / step: 1.1 (`docs/EXECUTION_PLAN.md` §4)
- Tags: `security` (config decoder: fuzz target, G5)
- Implementer: controller (Opus) · Reviewer: independent agent (Sonnet)
- Delivered in two review batches: **A** = 1.1a, 1.1b, 1.1d · **B** = 1.1c, 1.1e

## Goal

The shared vocabulary every later crate builds on, with the determinism seams (A11) and a strict
config decoder in place before the journal (1.2) exists.

## Scope

| Sub-WP | Deliverable (crate `nerofs-core` unless stated) |
|---|---|
| 1.1a | `id`: `InodeId` (64-bit, never 0, `ROOT` = 1, big-endian key bytes), `Generation` (32-bit, checked increment), `DatasetId` (128-bit random), `Lsn` (64-bit, checked increment). `format`: `FormatStamp` (version + feature sets, ruling 7) that refuses versions outside the supported range and unknown incompatible-feature bits (B-M1-09, A11). `error`: `Error` + `ErrorKind` + `Result` |
| 1.1b | `time`: `Timestamp` (wall, UTC, may be before 1970), `MonoInstant`, `Clock` trait, `SystemClock`; `ManualClock` behind feature `test-util`. `rand`: `Rng` trait, `OsRng` (OS CSPRNG via `getrandom`); `SeededRng` (SplitMix64) behind `test-util`. `crates/nerofs-core/clippy.toml` forbids direct `std::time`, `std::fs`, `std::env` and `getrandom` use in core outside the seam implementations |
| 1.1c | `config`: TOML decoder for `nerofs.toml` schema version 1, unknown keys rejected, size limit, errors with line and column, newer `config_version` refused with an upgrade message. `nerofs-server check --config <path>`. Fuzz target `fuzz/fuzz_targets/config_decode.rs` (cargo-fuzz). `config/nerofs.example.toml`, `docs/CONFIGURATION.md` |
| 1.1d | `durability`: `Durability` (`volatile`, `local-durable`, `replicated-durable`, `remote-durable`; `ARCHITECTURE.md` §4.2) with `satisfies()` (partial order, no `Ord`) |
| 1.1e | `metrics`: `Metrics` registry (prometheus-client, passed explicitly, no global), `nerofs_build_info`, OpenMetrics text encoding. `nerofs-server --config <path>`: loads and validates the config, installs the tracing subscriber from `[log]`, logs that no service exists yet and exits 1 |

## Rulings (controller, recorded in the ledger)

1. **Metrics listener moves to step 3.0.** ADR-0008 and G5 forbid any listener without a bound
   network zone, and the network gate is built in step 3.0 "before any listener". Phase 1 delivers
   the registry and the exposition format; the HTTP endpoint opens on the management zone in 3.0.
   Cost if wrong: one small WP earlier.
2. **No global state in core (I-34).** The tracing subscriber is installed by `nerofs-server` (the
   application), not by core; the metrics registry is a value passed to subsystems.
3. **Config keys exist only when code reads them.** Schema version 1 has `config_version` and
   `[log]`; each later WP adds the keys it consumes (DittoFS kept inert keys,
   `DITTOFS_FEATURE_INVENTORY.md` §6 item 21).
4. **`From<std::io::Error>` maps to `ErrorKind::Io` only.** Mapping host `ENOENT` to a client-facing
   `NotFound` silently is a bug class; callers that mean a client-visible error map it explicitly.
5. **`Durability` has no total order.** `replicated-durable` and `remote-durable` are different
   promises; neither implies the other.
6. **Test seams cannot reach production builds.** `ManualClock` and `SeededRng` exist only with
   feature `test-util` (or in core's own tests); `scripts/check-crate-graph.sh` fails if a normal
   (non-dev) dependency enables it.
7. **Format stamps use three feature sets (G2 batch A finding 2).** `FormatStamp` carries
   `compat`, `ro_compat` and `incompat` bits (ext4 semantics: ignore, open read-only, refuse) plus
   a format version, with a fixed 26-byte big-endian encoding (version 2 bytes, then three u64 sets).
   `min_version` is not in the stamp: it belongs to `FormatSupport`, the reader side, which says
   which versions a binary reads. A version-plus-incompat stamp would
   need a second format change the first time a feature is safe to read but not to write. No
   persisted structure uses it before step 1.2, so the layout can still change until then.
   Cost if wrong: one layout change before the journal freezes it.

## Rules

- No `unwrap`/`expect`/`panic!`/indexing that can panic on decoder input; all fallible paths return
  `Result`.
- Pre-1.0 dependencies pinned with `=` (`RUST_TECHNOLOGY_EVALUATION.md`).
- `SeededRng` is documented as non-cryptographic; production code receives `OsRng`.

## Acceptance criteria

1. `InodeId::new(0)` is `None`; `InodeId::ROOT.get() == 1`; key bytes round-trip big-endian;
   `Generation`/`Lsn` increments return `None` on overflow; `DatasetId` displays as 32 lowercase
   hex digits and parses back.
2. `FormatStamp::check` accepts a version in `min..=max` with known bits, opens read-only on
   unknown `ro_compat` bits, refuses a newer or older version and unknown `incompat` bits with
   `ErrorKind::UnsupportedFormat`; the 26-byte encoding matches a golden byte string.
3. `ManualClock` advances wall and monotonic time together; `MonoInstant` never goes backwards;
   `Timestamp` handles times before 1970; two `SeededRng` with the same seed give the same stream.
4. Clippy fails if `std::time::SystemTime::now`, `Instant::now`, `std::fs::*` or `getrandom` is
   called in core outside the seams (negative test on the lab VM).
5. Config: the example file decodes; an unknown key at any level is rejected with its line number;
   a missing `config_version` and a version of 0 are rejected; `config_version = 2` is refused with
   "newer" and the supported version even when it contains unknown keys; input over 1 MiB and
   invalid UTF-8 are rejected without panic.
6. `nerofs-server check --config <valid>` exits 0; an invalid file exits 1 and prints the line;
   a missing file exits 1; `nerofs-server --config <valid>` logs (text or JSON per `[log]`) and
   exits 1 with "no service is implemented yet".
7. The fuzz target builds and runs ≥ 10 minutes on the lab VM with no crash (G5 smoke; the 24 h run
   is step 1.6c); CI runs it for 60 s.
8. `Durability` names round-trip through `FromStr`/`Display`/serde; `satisfies` matches the table
   in the module docs.
9. `Metrics::encode` output contains `nerofs_build_info{version="<crate version>"} 1` and ends with
   `# EOF`.
10. G1 green locally on the lab VM and on GitHub.
