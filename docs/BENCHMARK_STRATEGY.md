# NeroFS — Benchmark Strategy

> Status: **Proposed** (Phase 0). **No NeroFS benchmark has been run; the only run so far is a dev-VM smoke run of the harness (`plan/phase-1/reports/bench-smoke/`), which is not publishable.** The Phase 1 metadata-engine spike measurements are in `plan/phase-1/reports/metadata-engine-spike.md`. Every number that appears in any
> NeroFS document must link to a result file produced by this harness.

## 1. Rules of fair comparison

1. Same hardware, same OS image, same kernel, same NIC, same client, same dataset.
2. Same durability: every system configured so an acknowledged write has the same durability
   class (for example all `local-durable` = fsync'd to local media). Results without matching
   durability are not published.
3. Same security: same encryption in transit (SMB3 encryption on/off, NFS with/without TLS),
   same signing, same authentication method.
4. Warm-up, then at least 5 runs; report median and spread; publish raw data and configuration.
5. Version and commit of every system under test recorded in the result file.

## 2. Systems under test

| System | Protocols compared | Notes |
|---|---|---|
| NeroFS | all it implements | builds with and without io_uring / thread-per-core backend |
| DittoFS v0.37.0+ | NFSv3/v4.x, SMB | upstream ships its own harness (`bench/`, dfsbench); reuse configs for comparability |
| Samba (latest stable) | SMB | with `vfs_io_uring` and without |
| Linux KSMBD | SMB | kernel server, upper bound reference |
| Linux knfsd | NFS | kernel server, upper bound reference |
| Chimera NAS | NFS, SMB, S3 | experimental; only if it builds reproducibly |
| rocketsmbd | SMB | only if feature set allows the workload |
| RustFS / SeaweedFS | S3 | for the S3 front-end |

## 3. Workloads

| Family | Tool (candidates) | Metrics |
|---|---|---|
| Sequential read/write, 1 MiB–4 MiB I/O | `fio` over the mount | MiB/s, CPU %, CPU-seconds per GiB |
| Random 4 KiB read/write, QD 1–64 | `fio` | IOPS, latency p50/p95/p99/p99.9 |
| Small files (create/stat/read/delete 4 KiB–64 KiB) | `mdtest`, `smallfile`, untar of a kernel tree | ops/s, p99 latency |
| Metadata storms (readdir 1M entries, rename trees) | `mdtest`, custom | ops/s |
| Concurrent clients (1–256) | `fio` multi-client, `smbtorture` bench | throughput fairness, tail latency |
| Mixed office workload (Windows) | Robocopy, Explorer copy, Office save patterns | wall time |
| S3 | `warp` (MinIO, AGPL — run as external tool only), `s3-benchmark` | ops/s, MiB/s, latency |
| Encryption overhead | same workloads with SMB3 AES-GCM, NFS-TLS, at-rest encryption on/off | delta % |
| Network | 1, 2.5, 10, 25 GbE where hardware exists; `tc netem` for WAN latency; NeroNet direct and relay paths | throughput vs RTT |
| Cache | hit ratio vs working-set size; cold vs warm | hit %, latency |
| Media | HDD, SATA SSD, NVMe | all of the above |
| Recovery | kill -9 under load, measure time to serve again and replay length | seconds, bytes replayed |

## 4. Harness

- `benchmarks/` holds declarative scenarios (TOML) and a runner that provisions VMs, runs the
  scenario, collects `fio`/`mdtest` JSON, host metrics (CPU, memory, disk, NIC) and the system
  configuration, and writes one result directory per run.
- Results are append-only and committed (or stored as CI artifacts) with the git revision.
- Regression gate (from Phase 3): a change that loses more than 5 % on a tracked scenario with
  statistical significance needs an explanation in the PR.

## 5. Decisions benchmarks must settle (each becomes an ADR)

- Async runtime and I/O backend: Tokio (epoll) vs Tokio + io_uring worker vs thread-per-core
  (Monoio/Glommio/Compio). See `RUST_TECHNOLOGY_EVALUATION.md`.
- Chunk size and hashing algorithm cost (BLAKE3 vs xxHash3 for integrity vs dedup).
- Metadata engine throughput under the small-file workload.
- Allocator (system, mimalloc, jemalloc) — only if profiling shows allocation cost.
- PGO/LTO gains on the final binary.
