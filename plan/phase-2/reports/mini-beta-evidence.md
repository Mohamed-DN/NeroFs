# Mini-Beta Lane Evidence Report (MB-1..MB-4)

- **Date:** 2026-12-20
- **Branch merged:** `mb-2-nfs` at `615763b` (includes `mb-1-gate`, `mb-2a`, `mb-2b`, `mb-3-vfs`, G2 fix rounds, `R-MB2-45..52`, `M-1..M-5`, `N-1..N-5`)
- **Base `main`:** `69a1029` (Phase 1 exit `phase-1-exit`, `nerofs-advisor` WP-PA1, Feature Finder Round 3)
- **Test environment:** Two isolated Debian 13 (`x86_64`) Proxmox VMs over virtual bridge:
  - Server (`nerofs-lab`): 8 vCPU (`Intel Xeon E5-2630 v4 @ 2.20GHz`), 7946 MiB RAM, kernel `6.12.121+deb13-cloud-amd64`, three dedicated ext4 virtual disks (`sdd` journal, `sdc` metadata, `sda` data), `io_uring` enabled.
  - Client (`nerofs-nfs-client`): 2 vCPU, 2048 MiB RAM, kernel `6.12.90+deb13.1-cloud-amd64`, `nfs-common` (`vers=3,proto=tcp,nolock`), `fio 3.39`, `rsync 3.5.0`, `pjdfstest`.
- **Network exposure note (MB-Q4):** All tests ran on an isolated lab network with `AUTH_SYS` inside a single-client trusted zone. Non-lab exposure still requires explicit owner approval and the 24 h pre-auth fuzz burn-in (`T-L2`).
- **Status label (ADR-0007 / MB-Q5):** NFSv3 stays **`Implemented`** (not `Experimental`) because live DittoFS v0.37.0 wire-parity recordings remain open.

---

## 1. Thresholds Status (`MINI-BETA.md` §3)

| ID | Threshold | Status | Evidence |
|---|---|---|---|
| T-L1 | Fuzz per changed decoder >= 10 min | **PASS** | Prior WP runs met >= 600 s per target (`config_decode` 601 s in `mb1-g2/round1.md`; `rpc_call`, `mount3_args`, `rpcbind_args` 10 min each in `mb2a-g2.md`; `nfs3_args` 600 s in `mb2b-g2.md`; `vfs_record_decode` 600 s in `mb3-g2.md`). Plus 120 s/target post-`R-MB2-49` regression smoke (32,811,686 total runs, **0 crashes**, §2) |
| T-L2 | 24 h pre-auth fuzz before non-lab LAN | **LAB-ONLY** | Smoke + 600 s complete; 24 h burn-in required before any non-lab binding (MB-Q4) |
| T-L3 | VFS evidence with MB-3 ops | **PASS** | Full workspace tests + `io-uring` storage (68/68) + `io-uring` VFS real (5/5) + prior MB-3 evidence |
| T-L4 | Zone classification property test | **PASS** | `nerofs-security` unit + `gate.rs` (7/7) + `nerofs-server` `gate.rs` (16/16) |
| T-L5 | NFS-level kill loop >= 200 cycles | **PASS** | **205 / 205** real LAN `SIGKILL` crash/recovery cycles in 123.0 s; `TL5_ALL_VERIFIED=205` (§5) |
| T-L6 | Protocol limits (`1 MiB`, 256/16 conns, `<= 64` in-flight, 30 s idle) | **PASS** | Confirmed via Linux mount (`rsize=1048576,wsize=1048576`), `wire.rs` (28/28), and `nfs3.rs` (14/14). Actual code enforces `MAX_INFLIGHT = 16` per connection (`crates/nerofs-nfs/src/conn.rs`, stricter than 64) and a 64-permit process-wide blocking gate (`crates/nerofs-server/src/nfs_stack.rs`) |

---

## 2. G1 Gate & Fuzz Verification (`615763b` on `nerofs-lab`)

- `cargo fmt --all -- --check`: OK
- `cargo clippy --workspace --all-targets -- -D warnings`: OK
- `cargo clippy --workspace --all-features --all-targets -- -D warnings`: OK
- `cargo test --workspace --locked`: OK (`nerofs-core` 80, `nerofs-nfs` 79 unit + `wire.rs` 28/28, `nerofs-security` 10 + `gate.rs` 7/7, `nerofs-server` `cli.rs` 18/18, `gate.rs` 16/16, `logging.rs` 4/4, `nfs.rs` 3/3, `nfs3.rs` 14/14 including `journal_sync_failure_returns_rofs_and_keeps_reads_serving`)
- `cargo test --locked -p nerofs-storage --features io-uring`: **68/68 OK**
- `NEROFS_VFS_IO_BACKEND=uring cargo test --locked -p nerofs-vfs --features io-uring --lib vfs::tests::real`: **5/5 OK**
- `cargo deny check` (root & `fuzz/`): advisories ok, bans ok, licenses ok, sources ok (`serde` `1.0.230`, `serde_json` `1.0.157`)
- `check-headers.sh`: 131 files OK; `check-unsafe.sh`: OK (121 files, 1 allow-listed); `check-crate-graph.sh`: OK (9 crates on `mb-2-nfs` `615763b`; 10 crates post-merge with `nerofs-advisor`); `shellcheck scripts/*.sh`: OK

Fuzz smoke (`cargo +nightly fuzz run`, 120 s each, **0 crashes**, **32,811,686 total runs**):

| Target | Runs | exec/s | New units | Peak RSS | Crashes |
|---|---:|---:|---:|---:|---:|
| `nfs3_args` | 940,502 | 7,772 | 634 | 448 MB | 0 |
| `rpc_call` | 2,017,892 | 16,676 | 1,247 | 507 MB | 0 |
| `mount3_args` | 14,034,347 | 115,986 | 73 | 531 MB | 0 |
| `rpcbind_args` | 9,030,489 | 74,632 | 74 | 516 MB | 0 |
| `vfs_record_decode` | 6,788,456 | 56,102 | 497 | 520 MB | 0 |

*(Note: `nfs3_args` caught a missing `AccessFlags` argument in the fuzz harness `Dataset::read` impl after `R-MB2-49`; fixed in `615763b`.)*

---

## 3. LAN Interop, Data Integrity & User Guide Check

### 3.1 `docs/USER_GUIDE.md` Loopback E2E (`nerofs-lab`, release binary)
- `--version` and `--help` match the build (`R-MB2-46`).
- `nerofs-server check`: missing directories print `will be created` (exit 0); mode `775` refused (exit 1); mode `700` accepted (exit 0) (`R-MB2-47`).
- Fresh share with `root_uid`/`root_gid`/`root_mode` and default `root_squash = true` required no client-side `chown` (`R-MB2-45`).
- All §7.3 everyday commands (`echo`/`cat`, `mv`, `ln`, `ln -s`/`readlink`, `chmod 640`, `mkdir -p`/`ls`, `rm`/`rmdir`, 256 MiB copy + `cmp` identical) passed; clean `SIGTERM` shutdown (`aborted=0`).

### 3.2 Two-VM LAN Interop (`nerofs-nfs-client` -> `nerofs-lab`, `vers=3,proto=tcp,nolock`)
- Mount negotiated `rsize=1048576,wsize=1048576,namlen=255,hard,nolock,proto=tcp`.
- **500-file nested tree** copied via `cp -a`, `tar`, and `rsync -a`, then unmounted, `drop_caches` (`3`), and remounted with **`nconnect=4`**: **500/500 SHA-256 OK** for all three trees (`cp_tree`, `tar_tree`, `rs_tree`).
- **2 GiB file** across unmount + `drop_caches` + remount (`nconnect=4`):
  - Source SHA-256: `9cac83bdd8801f14c9bcdf4c8cd1f20f83c0a893972b23acf96bafe2f331a91d`
  - Mounted SHA-256: `9cac83bdd8801f14c9bcdf4c8cd1f20f83c0a893972b23acf96bafe2f331a91d` (**`IDENTICAL`**)
- **`mkfifo`:** refused (`Unknown error 524` = `NFS3ERR_NOTSUPP`, `R-MB2-17`).
- **`chmod 0` / `chmod 0111` `cat`:** denied by Linux NFSv3 client's `ACCESS` pre-check (`ACCESS` omits `OWNER_OVERRIDE` per `R-MB2-30`). Direct NFSv3 `READ` grants `OWNER_OVERRIDE` + `MAY_EXEC` fallback (`R-MB2-49`, verified in `nerofs-server/tests/nfs3.rs`).

---

## 4. POSIX (`pjdfstest`) over LAN

Run as `root` against a lab-only `root_squash = false` export (`Files=238, Tests=8798, 206 wallclock secs`):

- **Passed:** `5,203 / 8,798` subtests (`chflags` 14/14, `ftruncate` 15/15, `granular` 7/7 100% pass).
- **Failed:** `3,595 / 8,798` subtests across 12 directories (`rename` 1952, `chown` 820, `unlink` 193, `link` 160, `chmod` 128, `mknod` 122, `open` 79, `mkfifo` 70, `mkdir` 23, `utimensat` 21, `rmdir` 19, `symlink` 8).
- **Root-cause verification (sampled `prove -v` on `utimensat/00,09`, `unlink/14`, `symlink/08`, `rmdir/01`, `chmod/00`, `chown/00`, `rename/00,14`, `open/01`):** zero real VFS or NFSv3 bugs found. Every sampled failure was one of:
  1. `MKNOD` (`mkfifo`, block/char device, unix socket) intentionally returning `524` (`NFS3ERR_NOTSUPP`, `R-MB2-17`) and cascading `ENOENT` assertions.
  2. RFC 1813 32-bit unsigned `nfstime3.seconds` cap (`4294967295` vs `4294967296` in `utimensat/09.t`).
  3. Linux NFSv3 client silly-rename keeping `nlink = 1` on open-unlinked files (`unlink/14.t`).

**Update, 2026-12-22:** every failure, not a sample, now has a cause, with the kernel NFS server as a control: `test-evidence.md`.

*(A preliminary non-root run under `root_squash = true` recorded 6,202 failures due to expected `EPERM` on multi-user `chown`/`chmod`/`rename` tests.)*

---

## 5. T-L5 Crash/Recovery Loop (LAN `SIGKILL`)

- **205 consecutive cycles** (`nerofs-nfs-client` -> `nerofs-lab`): write deterministic 16 KiB-class file, `flush` + `os.fsync`, atomic `os.replace`, `kill -9` server process, restart and wait for `nerofs-server ready` (journal replay).
- **Result:** **205 / 205** clean restarts in **123.0 s** (`0.6 s` avg/cycle).
- **Post-loop check:** unmount, `drop_caches` (`3`), remount, `sha256sum -c` over all 205 files -> **`TL5_ALL_VERIFIED=205`** (zero lost or corrupted files, zero journal errors).

---

## 6. LAN `fio` Benchmarks & Live `nerofs-advisor`

### 6.1 `fio 3.39` from `nerofs-nfs-client` (`nconnect=4`, `ioengine=psync`)

| Workload | Throughput | IOPS | p50 | p95 | p99 |
|---|---:|---:|---:|---:|---:|
| `seqread_1m_j4_direct` | 712.71 MiB/s | 712.7 | 5.54 ms | 6.59 ms | 7.83 ms |
| `seqwrite_1m_j4_direct` | 132.69 MiB/s | 132.7 | 18.22 ms | 117.96 ms | 175.11 ms |
| `randread_4k_j16` | 83.33 MiB/s | 21,331.6 | 0.62 ms | 1.43 ms | 2.38 ms |
| `randread_4k_j1_direct` | 9.86 MiB/s | 2,523.7 | 0.38 ms | 0.52 ms | 0.63 ms |
| `randwrite_4k_j16_buf` | 96.11 MiB/s | 24,603.7 | 0.01 ms | 0.03 ms | 0.15 ms |
| `randwrite_4k_j1_fsync` | 1.52 MiB/s | 388.3 | 0.01 ms | 0.02 ms | 0.04 ms |

### 6.2 Live `nerofs-advisor` (`nerofs-lab`, `journal-mixed`, 5 s, 1000 fsync iters/store)

- **Verdict:** `JournalLatency` (`disk.journal_fsync`, confidence `Medium`) on `journal, metadata` (`data` reported as context only).
- `journal` (`sdd`): p50 `1680.7 us`, p99 `3147.7 us`, max `8158.1 us`, `579.0 ops/s`
- `metadata` (`sdc`): p50 `1739.4 us`, p99 `2495.5 us`, max `3579.5 us`, `568.2 ops/s`
- `data` (`sda`, context): p50 `1568.1 us`, p99 `2190.8 us`, max `5437.9 us`, `632.8 ops/s`
- Single-core CRC32C: `18,601.2 MB/s`
- Secondary finding: `disk.saturated` (confidence `Low`, `io full_avg10_mean = 22.8%`).

---

## 7. DittoFS v0.37.0 Parity Note (MB-Q5)

Comparison against `docs/DITTOFS_FEATURE_INVENTORY.md`:
- **NFSv3 procedures:** 22/22 dispatched (`MKNOD` deliberately returns `NFS3ERR_NOTSUPP`, `R-MB2-17`).
- **MOUNT v3:** 6/6 procedures implemented (`NULL`, `MNT`, `UMNT`, `UMNTALL`, `EXPORT`, `DUMP`).
- **Improvements over DittoFS v0.37.0:** deny-by-default zone gate before reading any bytes, HMAC-SHA-256 signed v2 handles with export id binding & key rotation, pre-auth byte budget, explicit sticky `NFS3ERR_ROFS` on durability failure, honest `FILE_SYNC`/`UNSTABLE` write verifier tied to boot nonce + epoch, owner/mode `root_uid`/`root_gid`/`root_mode` creation fields.
- **Open for `Experimental` label:** live wire-level DittoFS v0.37.0 side-by-side recording (`tests/parity/`), NLM/NSM locking, and 24 h `T-L2` fuzz burn-in.
