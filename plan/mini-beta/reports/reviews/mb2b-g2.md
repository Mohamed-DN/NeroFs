# G2 review: MB-2b (NFSv3 procedures 0-21, DRC, pre-auth budget)

Branch `mb-2-nfs`, worktree `wt-mb2`, range `15bb3fd..e632903` (8 commits). The worktree HEAD is
`e632903`. I only read the code and did not re-run any tests.

## Verdicts

- **Spec compliance: ❌**
  - R-MB2-30 is not met for READ. The R-MB2-39 finding about knfsd is factually wrong.
  - The PC-60 / MINI-BETA §MB-2 requirement "WCC attributes captured with the operation" was
    weakened to "best effort" without a controller ruling.
  - The address-range obligation is only partly done.
- **Quality: Changes needed.** The DRC can enter an endless loop while it holds its mutex
  (Important I-1).

Finding counts: Critical 0, Important 3, Minor 5, Nit 5.

## Acceptance criteria and rulings

### WP-MB2 acceptance criteria (written for MB-2a; checked again for MB-2b's impact)

| # | Criterion | Status | Evidence |
|---|---|---|---|
| AC1 | XDR bounded, property tests, `finish` | ✅ | The new decoders use only `XdrReader` with explicit bounds: `nfs.rs:268` (`opaque(FHSIZE)`), `nfs3.rs:308-310` (names 1024), `nfs.rs:563` (`opaque(MAX_XFER)`), `nfs.rs:699` (path 8192). `to_vec()` runs only after the check. Every procedure ends in `r.finish()`. |
| AC2 | Record marking | ✅ | `record.rs` is unchanged. The pre-auth 8 KiB cap was removed as R-MB2-27 says (`conn.rs:380-393`). |
| AC3 | Golden bytes, MB-2a messages | ✅ | Unchanged. |
| AC4 | Forged, garbled and foreign handles | ✅ | `nfs3.rs` (server tests) `:829-871`: every byte flipped, short, long, zero, >64 bytes = GARBAGE_ARGS, other zone = STALE. |
| AC5 | Exact replies end to end | ✅ | `wire.rs` `error_replies_are_exact` was updated: NFS procedures 1/3/21 with no arguments give GARBAGE_ARGS; 22+ give PROC_UNAVAIL. |
| AC6 | Write, record and idle deadlines | ✅ | The `5baa974` flake fix is legitimate (see R-MB2-44). |
| AC7 | In-flight bound 16 | ✅ | Unchanged. |
| AC8 | SIGTERM closes the datasets | ✅ | Unchanged (`nfs_stack.rs` `close`). |
| AC9 | Fuzz targets and docs | ✅ | `fuzz/fuzz_targets/nfs3_args.rs` exists. The 600 s runs come from the report (⚠️ not re-run). TM and PC are updated. |
| AC10 | G1 gate | ✅ (report) | The report says the gate ran on `e632903` (⚠️ not re-run). |

### MINI-BETA §MB-2 acceptance criteria (carried in by R-MB2-34)

| Criterion | Status | Evidence |
|---|---|---|
| Golden tests for every procedure's arguments and results | ⚠️ partial | All 22 procedures are exercised in `crates/nerofs-server/tests/nfs3.rs`. The reply layouts are checked with an independent RFC-shaped parser plus `finish()`. There are no fixed byte vectors, except `fattr3`/`wcc` (`nfs3.rs:373-414`) and the BADHANDLE WRITE reply (`wire.rs` `a_one_mebibyte_write_is_read_before_any_mount`). See M-5. |
| `nfs3_args` fuzz at T-L1 | ✅ (report) | `fuzz/fuzz_targets/nfs3_args.rs`: 5.3 M runs in 600 s per the report. |
| Forged, garbled and foreign-dataset handles refused | ✅ | Server `tests/nfs3.rs:829-871`, `:925`. |
| Verifier changes across a restart | ✅ | Server `tests/nfs3.rs:1001-1027`. |
| Verifier changes after an injected sync failure | ⚠️ partial | `wire.rs:1502-1534` bumps a fake `epoch` by hand. No real VFS failure is injected. See M-5. |
| Retransmitted CREATE, REMOVE and RENAME return the cached reply | ✅ | Server `tests/nfs3.rs:1067-1108`, including a new connection and a different uid. |
| Every refused procedure is listed in PROTOCOL_COMPATIBILITY | ✅ | `docs/PROTOCOL_COMPATIBILITY.md:102-125` (section 1.2.0). |
| TM-MP-01..03, TM-AC-03, TM-RP-01 and TM-RP-03 linked | ✅ | `docs/THREAT_MODEL.md`, MB-2b entries. |
| Scope: "WCC attributes captured with the operation (PC-60)" | ❌ | `nfs.rs:211-230`: two separate `getattr` calls around the operation. The gap is documented as "best effort" at `PROTOCOL_COMPATIBILITY.md:115`, and no ruling covers it. See I-3. |

### Rulings R-MB2-30..34

| Ruling | Status | Evidence |
|---|---|---|
| R-MB2-30: WRITE uses the override | ✅ | `nfs.rs:578-587` (`AccessFlags::OWNER_OVERRIDE`). |
| R-MB2-30: SETATTR with a size uses the override | ✅ | `nfs.rs:399-403`. |
| R-MB2-30: ACCESS uses the plain check | ✅ | `nfs.rs:471-478` calls `ds.access` (the VFS `access` with `AccessFlags::NONE`, `crates/nerofs-vfs/src/vfs/ops.rs:593-595`). The test is at server `tests/nfs3.rs:878-891`. |
| R-MB2-30: READ follows knfsd | ❌ | knfsd **does** apply the override to READ (see I-2). `nfs.rs:531-533` uses the plain check, and the test at server `tests/nfs3.rs:897-900` locks that in. |
| R-MB2-31: XDEV across datasets or exports, before any VFS call | ✅ | `nfs.rs:775-790` (checks export id and dataset id), called at `:797` and `:837` before `blocking!`. The test is at server `tests/nfs3.rs:906-928`. |
| R-MB2-32: FSSTAT and FSINFO report the data store | ✅ | `nfs.rs:917-947` (`ds.statfs()`) and `:949-983`. The gap is documented at `PROTOCOL_COMPATIBILITY.md:110`. |
| R-MB2-33: every handle goes through `decode_handle` | ✅ | First handle: `nfs.rs:269`. Second handle (LINK, RENAME): `nfs.rs:776`. The generation check is in `node_attr` (`nfs.rs:196-205`). No other path builds an inode id. |
| R-MB2-33: LOOKUP `..` at the export root returns the root | ✅ | `nfs.rs:438-444`. READDIR `..` at the root: `nfs.rs:1170-1179`. The test is at server `tests/nfs3.rs:800-822`. |
| R-MB2-34: R-MB2-27 budget and reconnect-then-1 MiB WRITE test | ✅ (with M-1) | Budget: `conn.rs:44-147`, `:278-393`. One budget per process, shared between the nfs and rpcbind handlers: `nfs_stack.rs:175-188`. Tests: server `tests/nfs3.rs:1115-1133`; `wire.rs:1160-1214`. |
| R-MB2-34: L-5 per-connection share of the gate | ✅ (with M-2) | `export.rs:637-652`; MOUNT also uses it (`mount.rs:228`). |
| R-MB2-34: N-1 | ✅ | TM-AC-03 now says the 46-byte version 1 handle is superseded. |
| R-MB2-34: N-3 | ✅ | `secure_file.rs:98-128`, called from `handle.rs:396` and `datasets.rs:86`. |
| R-MB2-34: N-4 | ✅ | `PROTOCOL_COMPATIBILITY.md:124`. |
| R-MB2-34: N-5 | ✅ | `PROTOCOL_COMPATIBILITY.md:123` and TM-AC-03. |
| R-MB2-34: N-6 | ✅ | Deferred; it was optional (R-MB2-43). |
| R-MB2-34: documentation address ranges | ⚠️ partial | Only 192.168.x addresses were swept. See M-3. |
| R-MB2-34: MINI-BETA acceptance criteria | ⚠️ | See the table above. |

## Verdicts on the implementer rulings R-MB2-35..44

| Ruling | Verdict |
|---|---|
| R-MB2-35: verifier = boot nonce XOR epoch; UNSTABLE→volatile; DATA_SYNC and FILE_SYNC answered FILE_SYNC; COMMIT syncs the dataset | **Legitimate clarification.** It matches MINI-BETA §MB-2 and PC-72. The epoch is read after the write (`nfs.rs:588-589`), which is harmless only because every VFS failure is sticky (N-5). |
| R-MB2-36: CREATE modes | **Legitimate.** It matches knfsd (`nfsd3_create_file`: UNCHECKED on an existing file keeps only the size). The EXCLUSIVE verifier length is defined locally for the crate graph. |
| R-MB2-37: READDIR cookies 1 and 2 synthesised; TOOSMALL and eof rules | **Legitimate.** The code matches it (`nfs.rs:1138-1259`). VFS cookies are `>= MIN_COOKIE` (`ops.rs:135-140`). The doc text adds an inaccurate claim (N-1). |
| R-MB2-38: the DRC stores any outcome; a running duplicate is dropped; runs uncached when full | **Legitimate.** It follows the RFC 1813 §2.5 convention and R-MB2-12's "a miss is always safe". |
| R-MB2-39: READ has no owner override | **Weakens R-MB2-30 and is factually wrong.** Linux v6.12: `nfsd_read` → `nfsd_file_acquire_gc(..., NFSD_MAY_READ)` (`fs/nfsd/vfs.c:1276`), and `nfsd_file_do_acquire` calls `fh_verify(..., may_flags\|NFSD_MAY_OWNER_OVERRIDE)` (`fs/nfsd/filecache.c:1032-1033`). `nfsd_permission` then grants the owner (`vfs.c:2561-2563`) and allows read of a mode-111 binary (`vfs.c:2569-2572`). See I-2. |
| R-MB2-40: pre-auth budget accounting | **Legitimate** implementation of R-MB2-27, with an accounting leak (M-1). |
| R-MB2-41: the `Dataset` trait mirrors the VFS; `nerofs-nfs` gains a `nerofs-vfs` edge | **Legitimate.** The edge is allowed by R-MB2-1/4 and the crate-graph script. It only uses VFS value types. |
| R-MB2-42: all examples and tests use documentation ranges | **Overclaims.** Many 10.0.0.0/8, 10.x.x.x and fd00::/8 addresses remain in tests, docs and the example config (M-3). The ruling text should match what was done. |
| R-MB2-43: N-6 not built | **Legitimate.** R-MB2-29 made it optional. |
| R-MB2-44: two flaky tests fixed | **Legitimate; the fixes address the root cause, they do not hide anything.** (a) The write-deadline test raced two 300 ms timers whose outcomes are both "connection closed". Making the idle limit 5 s lets the test assert the reason it is about. The product code was not changed, and both reasons close the slot. (b) The tracing callsite interest cache: a global `Registry` default is the documented workaround, so scoped subscribers decide. Neither hides a product defect. |

## Findings

### Important

**I-1. A stale LRU tick in the DRC makes the eviction loops spin forever while the cache mutex is held, and an in-progress entry can expire into a double execution.**

- Where: `crates/nerofs-nfs/src/drc.rs:104-120` (`sweep`), `:221-239` (`begin_at`), `:124-137` (`evict_one`) and `:278-304` (`finish`).
- Cause:
  - `sweep`, and the expiry check in `begin_at`, remove an **`InProgress`** entry 120 s after it began.
  - A retransmission with the same key then gets a second live `Ticket`, and the procedure runs twice. R-MB2-12 says an InProgress entry is never evicted.
  - When both tickets call `finish`, the second call sets `e.tick` to a new tick and inserts it into `lru`. It never removes the tick the first `finish` inserted.
  - It also adds the reply length to `reply_bytes` a second time.
  - `evict_one` then picks the stale tick and calls `remove(&key)`, which removes the entry (or does nothing if the entry is already gone). The stale tick stays in `lru`, and `evict_one` still returns `true`.
  - Each of the three `while` loops, in `begin_at` (`:241`, `:246`) and in `finish` (`:287`), keeps calling `evict_one`, which keeps returning `true` without freeing anything.
- Failure scenario:
  - The storage stalls for more than 2 minutes, for example during a SAN or iSCSI path failover.
  - A Linux client's CREATE (xid X) is still running at 120 s. The client retransmits X (timeo=600, so at 60 s and again at 180 s).
  - At 180 s the expired entry is replaced and CREATE runs a second time. When the storage recovers, both executions finish.
  - The next time that client reaches 256 cached entries, `evict_one(Some(client))` spins forever with the `std::sync::Mutex` held. The same happens globally at 4096 entries or 16 MiB.
  - The Tokio worker that holds the lock spins. Every other cached NFS call blocks on the mutex and takes its worker with it.
  - The whole server process hangs and needs a restart.
- Fix:
  1. Never expire `InProgress` entries in `sweep` or `begin_at`. Keep them until their ticket finishes or drops; they are bounded by MAX_ENTRIES and `ProcOutcome::Drop`.
  2. Give each `Ticket` a unique id stored in the entry, so a ticket finishes or removes only its own entry.
  3. In `finish`, if the entry is already `Done`, remove its old tick from `lru` and subtract its old size first.
  4. Make `evict_one` pop the chosen lru tick (`lru.pop_first()` filtered by client) and return `true` only if an entry was actually removed.
  5. Add a unit test: begin, advance past EXPIRY, begin again, finish both, then fill the per-client cap.

**I-2. READ lacks knfsd's owner override and its read-for-exec fallback; the R-MB2-39 finding is wrong.**

- Where:
  - `crates/nerofs-nfs/src/nfs.rs:531-533`.
  - `Dataset::read` has no flags parameter (`export.rs` trait), and `Vfs::read` has no `read_with` (`crates/nerofs-vfs/src/vfs/ops.rs:901-909`, plain `perm::R`).
  - The test at `crates/nerofs-server/tests/nfs3.rs:897-900` asserts the wrong behaviour.
  - The doc row at `PROTOCOL_COMPATIBILITY.md:113` repeats the wrong finding.
- knfsd source, Linux v6.12:
  - `fs/nfsd/vfs.c:1276`: `nfsd_read` → `nfsd_file_acquire_gc(rqstp, fhp, NFSD_MAY_READ, &nf)`.
  - `fs/nfsd/filecache.c:1032-1033`: `fh_verify(rqstp, fhp, S_IFREG, may_flags|NFSD_MAY_OWNER_OVERRIDE)`.
  - `fs/nfsd/vfs.c:2561-2563`: the owner always passes.
  - `fs/nfsd/vfs.c:2569-2572`: "Allow read access to binaries even when mode 111", which falls back to `MAY_EXEC` for `NFSD_MAY_READ|NFSD_MAY_OWNER_OVERRIDE`.
  - `__nfsd_open` (`vfs.c:912-933`) has the same "client has already done an open" comment.
  - The implementer's own note ("the override is in `nfsd_permission` and `nfsd_open`") names exactly the path READ takes.
- Failure scenarios:
  - (a) A user runs an execute-only binary (mode 0711 or 0111, which is common for setuid helpers and some installers) from the export. The Linux client checks exec permission and then pages the binary in with READ. NeroFS answers NFS3ERR_ACCES and `exec` fails with EACCES, where knfsd would work.
  - (b) A program opens its own file, calls `fchmod(fd, 0)` and reads back. With knfsd the read works; with NeroFS the reads fail.
  - The code comment's argument ("the stateless handle cannot express an open descriptor") applies equally to WRITE, which does get the override, so the two are inconsistent.
- Fix:
  - Add `Vfs::read_with(p, ino, off, len, flags)`. It should grant `OWNER_OVERRIDE` to the owner of a regular file, and, when read is denied, fall back to the X permission for regular files, as `nfsd_permission` does.
  - Pass the flags through `Dataset::read` and call it with `OWNER_OVERRIDE` from READ.
  - Flip the test, and add a mode-0111 test.
  - Correct R-MB2-39 and the PROTOCOL_COMPATIBILITY row with the line citations above.
  - ACCESS stays without the override, per R-MB2-30.

**I-3. WCC pre-operation attributes are not captured atomically with the operation, contrary to PC-60 and MINI-BETA §MB-2.**

- Where:
  - `crates/nerofs-nfs/src/nfs.rs:211-230` (`with_wcc`). The same pattern is in RENAME (`:802-825`) and LINK (`:842-852`).
  - The deviation is documented as "best effort" at `docs/PROTOCOL_COMPATIBILITY.md:115` and `nfs3.rs:179-183`.
  - PC-60 (`PROTOCOL_COMPATIBILITY.md:313`) says: "NFSv3 WCC pre-op attributes (size, mtime, ctime) must be captured atomically with the operation". MINI-BETA §MB-2 says "WCC attributes captured with the operation (PC-60)".
  - No controller ruling relaxes this, and R-MB2-35..44 do not mention it.
- Failure scenario:
  1. Clients A and B write the same file or directory (shared log, build output directory).
  2. A's WRITE reads the pre-attributes.
  3. B's WRITE is applied.
  4. A's WRITE is applied, then the post-attributes are read.
  5. A receives pre = its cached (size, mtime, ctime). It concludes that only its own change happened, adopts the post-attributes and keeps its page or directory cache.
  6. B's bytes or entry stay invisible to A until another change produces a mismatched pre-image. This is the client-cache breakage PC-60 exists to prevent.
- Fix (either one):
  - (a) The VFS returns the pre-image and post-image of the target, and of the parent for namespace operations, taken under the mutation lock it already holds (`begin()`).
  - (b) Until then, send `pre_op_attr` = FALSE (always permitted by RFC 1813). The client then revalidates instead of trusting a pre-image that may be wrong. Keep the post-attributes.
  - Either way, record a controller ruling if a deviation from PC-60 remains.

### Minor

**M-1. Pre-auth budget accounting leaks the fragment headers of multi-fragment records while the connection stays busy.**

- Where: `crates/nerofs-nfs/src/conn.rs:322-324` gives back `record.len() + 4`, but `take` (`:384`) counted 4 bytes for every fragment header.
- The rest is returned only when nothing is buffered and no task runs (`:337-339`), or when the connection authenticates or closes.
- Failure scenario: an unauthenticated peer pipelines records of 256 fragments each and always keeps a partial record buffered. That leaks about 1 KiB of budget per record for as long as the connection lives, about 64 K records to pin the 64 MiB budget, which halts every other unauthenticated peer.
- This is bounded by connection limits, but the accounting is wrong.
- Fix: have `RecordDecoder` report the wire bytes consumed per completed record (payload plus 4 × fragments) and give exactly that back.

**M-2. The per-connection gate share is released when the request future is cancelled, while the blocking closure keeps running.**

- Where: `crates/nerofs-nfs/src/export.rs:637-652`. `own` is a borrowed `SemaphorePermit` dropped with the future; the global permit moves into the closure.
- When a connection closes, the request tasks are aborted and the share is freed while up to 8 VFS calls still hold global permits.
- Failure scenario: a peer sends 8 slow calls (for example 1 MiB FILE_SYNC writes on slow storage), closes, reconnects and repeats. It holds more than 8 of the 64 permits and starves other clients, which defeats L-5.
- Fix: put the per-connection semaphore in an `Arc` on `ConnContext`, use `acquire_owned`, and move that permit into the `spawn_blocking` closure next to the global one.

**M-3. The documentation-address sweep is incomplete, and R-MB2-42 overclaims.**

- Common LAN prefixes remain in:
  - `crates/nerofs-core/src/config.rs:1036`, `:1126-1267`, `:1302`;
  - `crates/nerofs-security/src/fabric.rs:239-314`;
  - `crates/nerofs-security/tests/gate.rs:87`, `:122`, `:196`;
  - `crates/nerofs-server/tests/cli.rs:182`, `:195`;
  - `docs/CONFIGURATION.md:82` (`10.0.0.5/32`, `fd00::/8`);
  - `config/nerofs.example.toml:25` (`fd00::/8`, a ULA, not 2001:db8::/32).
- R-MB2-29 asks for documentation ranges "instead of common LAN prefixes" before the lane merges, and R-MB2-34 hands that to MB-2b.
- None of these is the owner's real network, so this is not a secret leak.
- Fix:
  - Sweep 10/8 and fd00::/8 in examples, docs and tests to 198.51.100.0/24, 203.0.113.0/24 and 2001:db8::/32.
  - Keep a private prefix only where the test is about private-range parsing, with a comment saying so.
  - Correct R-MB2-42.

**M-4. The budget test depends on timing.**

- Where: `crates/nerofs-nfs/tests/wire.rs:1186-1195`. The test sleeps 150 ms, then asserts that at least 192 KiB of budget is held and that at most 2 peers finished sending.
- Failure scenario: on a loaded CI host or the shared lab VM, the server tasks have not read 192 KiB within 150 ms, so `held >= 192 * 1024` fails intermittently.
- This is the same class of flake that `5baa974` removed elsewhere.
- Fix: poll until `budget.available()` has not changed for a few intervals, with a deadline, then assert `held <= total` and that at least N bytes were read.

**M-5. Two MINI-BETA acceptance criteria are met only in weaker form.**

- (a) "Golden tests for every procedure's arguments and results": the replies are checked by parsing them with a second decoder. There are no hand-computed byte vectors per procedure, unlike the MB-2a goldens.
- (b) "Verifier changes after an injected sync failure": `wire.rs:1502-1534` changes `FakeDataset::epoch` by hand. A real VFS sync failure (the journal fault injection MB-3 has) is never shown to change the WRITE or COMMIT verifier end to end.
- Fix:
  - Add byte vectors for at least one reply of each distinct shape: `post_op` only, `wcc`-only fail, `created`, `RENAME`, `LINK`, `READ`, `WRITE`, `READDIR(PLUS)` entry, `FSINFO`, `FSSTAT`, `PATHCONF`.
  - Add one server test that injects a journal sync failure with the `test-util` hooks and asserts that a later WRITE or COMMIT gives a new verifier, or ROFS.

### Nit

**N-1. Inaccurate rows in `docs/PROTOCOL_COMPATIBILITY.md`.**

- `:107`: MKNOD cites "R-MB2-28", which is the AC5 pipes ruling. It should cite the scope split, R-MB2-17.
- `:118`: "A cookie the dataset no longer knows gives NFS3ERR_BAD_COOKIE" is wrong. Only a verifier of another directory does (`ops.rs:1469-1474`); a removed entry's cookie simply continues.
- `:88`: MOUNT v3 still says "Planned (Phase 3)".

**N-2. `apply_rest` cites a rule the RFC does not contain.**

- Where: `crates/nerofs-nfs/src/nfs.rs:1057-1075`.
- The comment cites "RFC 1813 §3.3.8" for swallowing a refused attribute after CREATE or MKDIR. The RFC says nothing of the kind, and knfsd's `nfsd_create_setattr` returns the error.
- The returned attributes are truthful, so no client is misled.
- Fix: correct the comment, or return the error.

**N-3. `remove_stale_temp_files` depends on `/proc` without saying so.**

- Where: `crates/nerofs-nfs/src/secure_file.rs:119`. Liveness is judged by `/proc/<pid>`.
- On a unix without `/proc`, a live concurrent writer's temporary file would be deleted.
- Fix: gate it to Linux, or document it.

**N-4. A bad second handle is not audited.**

- Where: `crates/nerofs-nfs/src/nfs.rs:776-780`. A BADHANDLE second handle (LINK or RENAME) is refused without the rate-limited `audit` event the first handle gets (`:271-285`).

**N-5. The write verifier is read after the write.**

- Where: `crates/nerofs-nfs/src/nfs.rs:588-589`. This is safe today only because every failure is sticky, so no later COMMIT can succeed with the new epoch.
- Reading the epoch before the write is the order that stays safe if a non-sticky failure kind ever appears.

## ⚠️ Could not verify

- None of the gate results were re-run:
  - the 617 tests, fmt, clippy, deny and the header, unsafe and crate-graph scripts;
  - the 600 s fuzz runs: `nfs3_args` 5,327,173 runs; `rpc_call`, `mount3_args` and `rpcbind_args` as reported.
- **Smoke test.**
  - `smoke-out.txt` exists and matches the report: mount rc 0, the link, symlink and chmod listing, the 100 MB sha256 equal before and after `drop_caches`, umount rc 0, 0 warn or error log lines.
  - The commands of the second ("CMP-EQUAL", `b6ece279…`) run are not in the raw log, only its output.
  - The smoke ran as root with `root_squash=false` over loopback, so squash, permissions and the DRC were not smoked.
- Linux client interop (READDIRPLUS sizing, retransmission behaviour against the DRC, an exec-only binary) is left to MB-4.
- **knfsd lines.**
  - They come from Linux v6.12 fetched through the jsDelivr GitHub mirror (`torvalds/linux@v6.12`), not from kernel.org.
  - Other kernel versions may number the lines differently. The `__nfsd_open` comment and the `nfsd_permission` logic are long-standing.
- I did not trace whether a real MB-3 journal sync failure increments `failures.events()` for every failure kind. That belongs to MB-3, which was approved.
- The timing of the I-1 trigger (an operation running longer than 120 s) is inferred from the code. No reproduction was run.

---

## Re-review after fix round (2026-12-20, independent read-only reviewer)

- **Reviewer verdict:** Changes requested *(Minor only — 0 Critical, 0 Important)*; all Important findings (`I-1..I-3`), usability rulings (`R-MB2-45..47`, `R-MB2-52`), `M-1`, `M-2`, `M-4`, `M-5(b)`, and `N-1..N-5` **PASS**.
- **Two remaining Minors and three Nits fixed immediately after re-review:**
  - Minor 1 (`M-3`): swept remaining private prefixes in `crates/nerofs-core/src/net.rs` tests to RFC 5737/3849 ranges.
  - Minor 2 (`M-5a`): added `golden_success_reply_vectors_for_all_nfs3_shapes` in `crates/nerofs-nfs/src/nfs.rs` verifying exact hand-computed RFC 1813 bytes for `CREATE`, `READ`, `WRITE`, `RENAME`, `LINK`, `FSSTAT`, `FSINFO`, `PATHCONF`, and `READDIR`.
  - Nit 1 (`secure_file.rs`): gated the `remove_file` block under `#[cfg(target_os = "linux")]` to avoid unreachable code off Linux.
  - Nit 2 (`nfs3.rs`): corrected comment `present/present` -> `present/absent`.
  - Nit 3 (`docs/USER_GUIDE.md`): updated lines 458 and 466 for `check` and `root_uid`/`root_gid` defaults.
- **Re-verification:** targeted G1 run on `nerofs-lab` passed (`fmt`, `clippy`, `clippy --all-features`, `cargo test --locked -p nerofs-core -p nerofs-nfs`, `check-headers` 131, `check-unsafe` 121/1, `check-crate-graph` 9, `shellcheck`).
- **Fuzz smoke (`nerofs-lab`, `cargo +nightly fuzz run`, 120s each, 0 crashes):**
  - `nfs3_args`: 940,502 runs (7,772 exec/s, 634 new units, 448 MB RSS) — fixed `Dataset::read` 6-arg `AccessFlags` signature caught by this run
  - `rpc_call`: 2,017,892 runs (16,676 exec/s, 1,247 new units, 507 MB RSS)
  - `mount3_args`: 14,034,347 runs (115,986 exec/s, 73 new units, 531 MB RSS)
  - `rpcbind_args`: 9,030,489 runs (74,632 exec/s, 74 new units, 516 MB RSS)
  - `vfs_record_decode`: 6,788,456 runs (56,102 exec/s, 497 new units, 520 MB RSS)
