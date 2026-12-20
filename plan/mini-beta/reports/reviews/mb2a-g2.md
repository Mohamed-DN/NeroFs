# G2 review: WP-MB2a (RPC/XDR, record marking, AUTH_SYS, handles, MOUNT v3, rpcbind, dataset lifecycle)

- Reviewer: G2, tags security and integrity. I did not write this code. I reviewed it by reading only; no Rust toolchain was available.
- Reviewed: branch `mb-2-nfs`, commits 33b508c..3f5999a on 042d881 (review package `mb2a-review-package.txt`, implementer report `mb2a-report.md`).
- Inputs read: WP-MB2 (R-MB2-1..19, acceptance criteria), WP-MB1 R-MB1-11/22/24, the THREAT_MODEL and PROTOCOL_COMPATIBILITY diffs, the PC-1/PC-80/PC-81 rows on the branch, and the CI workflow (runner images).
- Line numbers point at the files on `mb-2-nfs`. I worked them out from the review package hunks.

## Verdicts

- **Spec compliance:** 8 of 10 acceptance criteria are met. AC5 and AC9 are only partly met. Two rulings are not implemented as written: R-MB2-6 (the record deadline, see M-1) and R-MB2-8 ("never root", see M-4).
- **Security/Quality:** **Changes needed.** I found no Critical or High issue and no exploitable flaw in the MB-2a surface itself. Four Medium findings need action. M-1 and M-2 are small code fixes, M-4 is a config check, and M-3 needs a ruling before MB-2b freezes the use of handles.

Counts: Critical 0, High 0, Medium 4, Low 9, Info 4.

## Acceptance criteria (MB-2a)

| AC | Verdict | Evidence / gap |
|---|---|---|
| 1 XDR bounded, 20 000-case round trip, truncations fail, trailing fails | ✅ | `xdr.rs`: every length is checked against its max and against `remaining` before slicing; `array_len` uses `checked_mul`; the reader never allocates; padding is strict. The property test covers u64/u32/bool/opaque/i64 but not i32, `fixed_opaque` or arrays (L-9). `enum_u32` from R-MB2-5 does not exist; it is unused. |
| 2 Record marking edge cases | ✅ | `record.rs` tests cover all listed cases. The cap is checked at the header (`record.rs:147`), the buffer grows only with bytes that arrived, and a 2 GiB claim is refused. |
| 3 Golden bytes | ✅ | All message kinds listed are present. **I recomputed the handle golden MAC independently** with .NET HMACSHA256 (key 00..1f, label plus 30 bytes): `437e43e9e4c23ff5aaa7aa9d158c73b1`, which matches `handle.rs` GOLDEN. |
| 4 Forged, garbled, foreign and zero-inode handles; key file rules | ✅ | Bit flips across all 46 bytes, lengths 0..64, another key, an unknown dataset, an edited dataset id, 0600 on create, group/other bits, symlink and malformed file are all tested. The `ZeroInode` branch itself is never exercised: the test only reaches `BadMac` (L-9). |
| 5 End to end, two zones, exact replies, hidden MNT is NOENT **and audited** | ❌ partial | `server/tests/nfs.rs` covers rpcbind per zone, EXPORT filtering, a MNT handle that verifies, and NOENT for a hidden export over real sockets. The exact-reply matrix (AUTH_NULL/SYS, BADCRED, program/version/procedure, garbage, rpcvers 3) runs only over in-memory pipes (`wire.rs`), not a real socket. **No test asserts the audit event** for the hidden or refused MNT; nothing captures `target: "audit"`. |
| 6 Write deadline after auth, record timeout, post-auth idle | ✅ | `wire.rs` tests these (64-byte pipe after a MNT, a stalled record, a slow drip, idle). The R-MB1-22 obligation is met: the whole-reply deadline applies before and after authentication. The tests do not catch M-1. |
| 7 In-flight bound of 16 | ✅ | `at_most_sixteen_requests_run_at_once_and_the_rest_wait_unread`. The test shows that a 17th request is not dispatched. It does not show that the socket is not read: all 20 records come in one read. The design is right: a permit is taken before the next read. |
| 8 SIGTERM closes every dataset; unopenable dataset gives exit 1 | ✅ (weak evidence) | Exit 0 is tied to `Vfs::close` returning Ok (`main.rs` `closed.map_err`), so the checkpoint path ran. The key-file test gives exit 1. However the dataset in the process test is **empty**, so "no replay" is never shown with a dirty journal (see the concern 8 judgment below). |
| 9 Fuzz 10 min each; TM, PC and CONFIGURATION updated | ❌ partial | The fuzz runs are fine (see concern 2). TM-AC-02/03, TM-MP-01/02, TM-RP-01/03, PC §7.1 and CONFIGURATION were updated. **PC-1 and PC-81 rows were not touched**, and PC-81 still says `AUTH_TOOWEAK` for AUTH_SYS from a zone not on the allow-list, while MB-2a answers `MNT3ERR_NOENT` (L-8). TM-MP-03 was not touched. |
| 10 G1 on the final commit | ✅ (per report) | I did not re-run it. Shellcheck does not apply: no script was touched. |

## Findings

### Medium

**M-1: the record deadline never resets while traffic is pipelined, so a busy connection is killed after 30 s (R-MB2-6 not implemented as written).**
`crates/nerofs-nfs/src/conn.rs:161` and `:211-222`. `partial_since` is reset only in the `else` branch, which runs when the decoder has **no** partial record when the loop reaches the read. Consider a client that streams records back to back, so each 64 KiB read ends inside the next record (every Linux WRITE pipeline in MB-2b, or a burst of MOUNT/rpcbind calls split at read boundaries). That client is "partial" at every check, so `partial_since` keeps the time it first became partial, and `RecordTimeout` fires 30 s later although every record completed within milliseconds.
- In MB-2a this is reachable by any long pipelined call stream.
- In MB-2b it disconnects every sustained writer every 30 s; the reconnect and retransmit path then depends on the DRC.
- **Fix:** start the timer per record. For example, have `RecordDecoder` count completed records (or return the instant a record started) and reset `partial_since` whenever a record completes. Add a test that streams more than `record_timeout` worth of records cut mid-record on every push and expects no close.

**M-2: before authentication, the records of blocked requests stay in memory (about 18 MiB per connection).**
`conn.rs:195-200`. The spawned task keeps `record` (up to 1 MiB + 64 KiB) alive while it waits on `tx.send(bytes).await`.

Attack, from any peer in a trusted zone with no MNT:
1. Pipeline about 100k NULL calls without reading. The 28-byte replies fill the socket send buffer and the writer blocks.
2. Send 16 records at the maximum size. Each becomes a task that holds its record while it waits for the writer.
3. Add one partial record in the decoder.

The connection now holds about 18 MiB for up to the 30 s write deadline and is then closed. Peers reconnect and repeat. With the defaults (16 connections per peer, 256 in all) that is about 290 MiB per peer and about 4.6 GiB per server, all before authentication. TM-MP-02 asks for pre-auth limits on bytes.

**Fix:** drop the record before sending: bind the outcome, `drop(record)`, then `send`. That is one line and removes about 16 MiB. Also consider a pre-authentication record cap of a few KiB: no MB-2a call needs more than about 1.5 KiB, and WRITE needs a handle anyway. Record the remaining bound (1 partial record plus 16 small replies per connection) in the TM-MP-02 residual.

**M-3: the handle layout binds no export, so MB-2b cannot tell which export's zone or squash policy applies (design; decide it before MB-2b).**
`handle.rs:7-15`, `handle.rs:221` (`encode`), R-MB2-11. A handle names only dataset, inode and generation. The same dataset may be exported twice with different zones and different `root_squash`/`anon_*` (`config.rs` allows this).

Failure scenario in MB-2b:
1. Export `pub` (`/`, zone `lab`, `root_squash = false`) and export `proj` (`/proj`, zone `lan`, `root_squash = true`) share a dataset.
2. A `lan` client holds a handle inside `/proj`.
3. The NFS layer has no MAC-covered way to know that the handle came from `proj`. Policy must then be guessed by zone or by walking ancestors.
4. Any handle obtained while in `lab` (or sniffed, since the zone is the only trust) and replayed on a `lan` connection, or a directory renamed out of `/proj` by a `lab` client, gives a `lan` principal access outside its export, possibly unsquashed.

The MAC stops forging but not export confusion. TM-AC-03's "per-op `decide()` re-check" needs the export to be known.

**Fix (pre-release, cheap now):** add a MAC-covered export id (or index) to the handle, check on every decode that the export is visible to the connection's zone, apply that export's squash policy, and stop LOOKUP ".." at the export root. Record a ruling (R-MB2-20) before MB-2b. If the team keeps the current layout, write down the ancestor-walk rule and the residual in TM-AC-03 and PC-1.

**M-4: `anon_uid`/`anon_gid` may be 0, so AUTH_NULL and squashed root become root, against R-MB2-8 "never root".**
`crates/nerofs-core/src/config.rs:254` (fields) and `:783` (`validate_exports` has no check). With `anon_uid = 0`, `Principal::squash` (`rpc.rs:262-293`) maps AUTH_NULL and squashed uid 0 to uid 0. Nothing uses the principal in MB-2a, so this is latent; in MB-2b, any trusted-zone host with no credentials at all acts as root on that export.
- **Fix:** refuse 0 for both fields in `validate_exports` (an explicit future opt-in can be added by ruling), and add a test to `export_rules`.

### Low

- **L-1: the key file and `dataset-id` are not created atomically** (`handle.rs:435-466`, `datasets.rs` `load_or_create_dataset_id`). The sequence is `create_new`, then write, then fsync in place. A crash or power loss after the create and before the data reaches disk leaves an empty or short file. The next start refuses it, which is fail-closed (no silent new key), but an operator must delete it by hand. **Fix:** write to a temp file in the same directory, fsync it, `link`/rename it with no-replace semantics, then fsync the directory.
- **L-2: hardening when reading the key file** (`handle.rs:395-426`).
  - `symlink_metadata` is followed by an `open` without `O_NOFOLLOW`, so the "no symlink" rule is open to a race. The mode is re-checked on the opened file, which is good.
  - Neither the file owner (should equal euid) nor the parent directory permissions are checked. `private_dir` sets 0700 only on directories it creates (`datasets.rs`).
  - If `metadata_dir` is group- or world-writable, a local user can replace the file with their own 0600 file whose key they know, and so forge handles.
  - **Fix:** check the owner and the directory mode, and open with `O_NOFOLLOW` (via `custom_flags`).
- **L-3: root squash is not applied anywhere in production code in MB-2a.** `Principal::squash` is called only by tests. R-MB2-8 says "MB-2a applies and tests it for MOUNT's audit identity", but `audit_mount` (`mount.rs:162-188`) logs no uid/gid at all. Either log the squashed identity or amend the ruling.
- **L-4: log volume that a peer can drive.**
  - `mount.rs:245`: "mount list is full" is a `warn` with no rate limit on every MNT once the table holds 4096 entries.
  - Allowed MNT audit events have no limit either (16 in flight per connection, per R-MB1-24). Any trusted-zone peer can repeat MNT at line rate.
  - **Fix:** route the "full" warning through a `LogLimiter`. For allow events, consider one per (peer, export) per interval, or accept this as a documented residual.
- **L-5: `BlockingGate` is one process-wide FIFO of 64 permits with no share per connection or per peer** (`export.rs:281-325`). One peer with 4 connections of 16 MNTs (MB-2b: any VFS-bound procedure) holds every permit and queues everyone else. This is harmless in MB-2a, where resolve is fast. Note it for MB-2b (for example, a cap per connection below 16, or fair queuing).
- **L-6: GETADDR builds the universal address from the rpcbind connection's local IP** (`rpcbind.rs:142`), not from the address the chosen NFS listener is bound to. If `nfs` is bound to a specific IP different from the one rpcbind was reached on, the client is sent to an address where nothing listens. This is functional, not security. Use the NFS listener's bound address when it is not a wildcard (`PortTable` can carry it).
- **L-7: the verifier flavour is not checked** (`rpc.rs:144`). An AUTH_SYS credential with an RPCSEC_GSS (or any) verifier of up to 400 bytes is accepted. RFC 5531 expects AUTH_NONE verifiers with AUTH_NONE/AUTH_SYS credentials. Answering `AUTH_BADVERF` for any other flavour would be stricter and consistent with "no downgrade". Low.
- **L-8: documentation drift.**
  - PC-81 (`AUTH_TOOWEAK` for AUTH_SYS from a zone not on the allow-list) disagrees with MB-2a (`MNT3ERR_NOENT`, R-MB2-14). Either amend PC-81 with the deviation or rule on it.
  - PC-1 has no MB-2a status.
  - The new TM-RP-01 text says the DRC key includes "client address **and port**". R-MB2-12 keys on the **IP only**, which is correct: a key that includes the port would miss every retry after a reconnect.
  - R-MB2-4 in the brief still says an `aws-lc-sys` OpenSSL exception is added; the implementer found none was needed. R-MB2-2 names `resolve_dir(&[&str])`; the code has `resolve(&[String])`.
  - The CHANGELOG and LICENSE row say 1.18.1; the lock file resolves aws-lc-rs 1.19.0.
- **L-9: test gaps.**
  - The `ZeroInode` branch is never reached. Sign an inode-0 handle in the test module with `HandleKeys::mac`.
  - No audit assertion for MNT (AC5).
  - The XDR property test leaves out i32, `fixed_opaque` and arrays.
  - SIGTERM is never tested with a dirty journal (concern 8).
  - The exact-reply matrix is not run over a real socket (AC5).

### Info

- **I-1:** `serve_async` opens (and recovers) the datasets before installing the signal handlers (`main.rs:~142`). A SIGTERM during a long replay kills the process with the default action. This is safe, because the journal replays again, but installing the handlers first and checking them after the open would make stopping during startup clean.
- **I-2:** If `dataset-id` is lost while metadata exists, a new random id file is written before `Vfs::open` refuses the stamp mismatch. The refusal is right, but the bad file stays and must be removed when restoring. Consider writing the id only when the metadata directory is new.
- **I-3:** Key bytes (`[u8; 32]` and the hex `String`) are not zeroized after parsing. This is acceptable for a key that sits on disk, and is noted only for completeness.
- **I-4:** R-MB2-7 says a record shorter than 24 bytes gets no reply. A 12-byte record with `rpcvers != 2` gets `RPC_MISMATCH` before the length rule applies. This is harmless.

## Checked and found correct (no finding)

- **XDR:**
  - Opaque and string lengths are bounded and checked against `remaining` before `take`. `take` uses `checked_add`.
  - Padding is strict. `rest()` hands the arguments over and each procedure calls `finish()`, so trailing bytes become `GARBAGE_ARGS`. String and opaque share an encoding, and names are bytes.
- **Record marking:**
  - The 31-bit length goes to `usize`, the sum uses `saturating_add` against the cap before any byte is accepted, and zero-length fragments count toward the 256.
  - A lone empty last fragment becomes an empty record, which `parse_call` treats as Truncated and the connection closes. The error is sticky. The `ready` queue is bounded by one 64 KiB read.
- **AUTH_SYS:**
  - Machine name at most 255, gids at most 16 through `array_len(16, 4)`, the body consumed exactly.
  - AUTH_NONE must have an empty body. Every other flavour gets `AUTH_BADCRED` with no fallback.
  - Root squash maps uid 0 and gid 0 and drops gid 0 from the supplementary list; AUTH_NULL is always anonymous (but see M-4).
- **Handle MAC:**
  - HMAC-SHA-256 from aws-lc-rs, truncated to 16 bytes, compared with `constant_time::verify_slices_are_equal`. The label is fixed and every field has a fixed size, so there is no ambiguity.
  - Keys are 32 bytes from `OsRng`. Key ids are 1..=255, unique, at most 4, and an all-zero key is refused. Error messages never contain key bytes (tested).
  - Foreign, garbled and truncated handles all give a `HandleError`. In MB-2a no handle is decoded from the wire, so the error kinds cannot leak.
- **Export confinement:**
  - Config refuses a relative path, `.`, `..`, NUL, empty components and over-long paths.
  - `RealDataset::resolve` walks with `lookup` and never follows symlinks: a symlink in the middle gives `NotADirectory`, a symlink at the end gives `NOTDIR`.
  - The client's `dirpath` only selects an export name: `/<name>` with an optional trailing `/`, no NUL, UTF-8 only.
- **Zones:**
  - The zone comes from the gate's `AcceptedConnection`, never from the wire. `find_visible` is the only resolver.
  - A hidden export and a missing one both answer NOENT; the real reason goes to the audit log only. DUMP shows only the caller's own entries that are still visible.
  - Exports and the `rpcbind` protocol require trusted zones.
- **rpcbind:** registration is read-only (v2 0 and 3; v3/v4 0 and 3; everything else `PROC_UNAVAIL`). It knows only NFS v3 and MOUNT v3 over TCP and answers with the port of the first `nfs` listener bound to the caller's zone, otherwise 0 or `""`. The rpcbind listener serves program 100000 only and the nfs listener does not serve it (tested).
- **Lifecycle:**
  - Datasets open before bind, and a failure closes the ones already open.
  - On shutdown the handlers are dropped and then `Vfs::close` runs. A VFS that is still referenced (aborted drain, or a `spawn_blocking` resolve still running) is logged and gives exit 1, and the journal replays at the next start.
  - The graceful driver path waits for every request task and flushes replies within the deadline.
- **R-MB1-22:** the whole-reply write deadline holds in every state and is tested with a peer that never reads after MNT.

## Implementer concerns: my judgment

- **Concern 2 (two fuzz targets ran before the last fixes): acceptable, not blocking.**
  - The fixes touched `mount.rs` (the NUL fix, squashed into f5bd680) and `handle.rs` plus test lint (3f5999a).
  - `rpc_call` reaches only `record.rs`, `rpc.rs` and `xdr.rs`; `rpcbind_args` reaches only `rpcbind.rs` and `xdr.rs`. Neither reaches the changed files.
  - The history was rewritten, so the tree those runs used cannot be named by a commit.
  - A 10-minute re-run of both on 3f5999a (or on the M-1/M-2 fix commit, which changes `conn.rs`, a file no target reaches) is cheap and would make the evidence exact. Do it with the fix round.
  - Also note that libFuzzer's default `-max_len` (4096) means the near-cap record paths are covered only by unit tests.
- **Concern 4 (aws-lc-rs needs cmake and a C compiler; CI unverified): low risk, verify on the first CI run.**
  - `ci.yml` uses GitHub-hosted `ubuntu-24.04` and `ubuntu-24.04-arm`, whose images ship gcc/clang and cmake, so the build should work.
  - It stays UNVERIFIED until a CI run on this branch is green on both architectures (the arm runner is the one to watch).
  - The real addition is a C toolchain as a build requirement and a bundled C code base (AWS-LC) in the TCB. That is accepted by MB-Q7 and RUST_TECHNOLOGY_EVALUATION, and the LICENSE_COMPLIANCE row records it.
- **Concern 7 (DRC is design only): acceptable for MB-2a.** MOUNT and rpcbind are idempotent, and the brief scopes the cache to MB-2b.
  - The R-MB2-12 design is sound: IP-only key, keyed SipHash of the arguments, principal after squash, InProgress drop, bounds, never evicting an InProgress entry.
  - Fix the TM-RP-01 text that adds the port (L-8).
  - Residual: a trusted-zone peer with 16 source addresses can fill 4096 entries and evict other clients' entries, which can re-execute a non-idempotent retry. Note this in TM-RP-01 when MB-2b builds the cache.
- **Concern 8 (no kill -9 test of the SIGTERM path): the gap is real but non-blocking for MB-2a.**
  - kill -9 is the crash path, already covered by the VFS crash tests. What is missing is a **SIGTERM with a dirty journal** test.
  - In the current tests the only mutation (`mkdir`) is checkpointed by an explicit `stack.close()` before the server ever runs, and the process test's dataset is empty. A regression that skipped the checkpoint would still pass.
  - Add before MB-2b (when NFS writes exist): mutate through `stack.dataset(..).vfs()` while the server runs, send SIGTERM (or call `shutdown` in-process), then reopen and assert that recovery replayed nothing, for example from a "replayed N records" log field or an empty journal directory, and that the data is present.

## Required for approval

1. Fix M-1 and add the pipelined-stream test.
2. Fix M-2 (drop the record before `send`; a pre-auth record cap is optional but recommended) and update the TM-MP-02 residual.
3. Fix M-4 (refuse anon id 0) with a config test.
4. Record a ruling for M-3 (export id in the handle, or the documented alternative and its residual) before MB-2b starts.
5. Complete AC5 (assert the MNT audit event for a hidden export, with `reason=zone_not_allowed`) and AC9 (update PC-1 and PC-81 with the NOENT deviation, TM-MP-03 note), and fix the L-8 TM-RP-01 text.
6. Re-run the three fuzz targets on the final commit.

The Low and Info items may be fixed in this round or logged in `plan/DECISIONS.md` as accepted or deferred.

## Re-review round 1

**Verdict: APPROVED for MB-2a (security: approved; integrity: approved), with one condition that blocks MB-2b only:** before any MB-2b work starts, amend R-MB2-21 and R-MB2-9 for the NFS connection that never sends MNT (see Q3). The Low and Info items below do not block.

Range reviewed: `3f5999a..7afd4c1`, by reading (no Rust toolchain). I relied on the implementer's report for the gate run (537 tests green on 7afd4c1) and for the fuzz numbers.

### Required items

| Item | Status | Evidence |
|---|---|---|
| M-1 (record deadline reset by pipelined data) | **Resolved** | `partial_since` is now cleared only when `decoder.completed_records()` advances, not on each push. `pipelined_records_cut_mid_record_never_trip_the_record_deadline` feeds chunks of 2/3 of a 44-byte record plus 1 byte, 15 ms apart, about 1.1 s in total. The old code fails it. The timing margin is thin but the test is meaningful. |
| M-2 (record held across `tx.send`; memory bound) | **Resolved** | The task does `handle_record(...).await; drop(record);` before `tx.send`. `PRE_AUTH_MAX_RECORD = 8 KiB` is enforced at the fragment header via `set_max_record`, which is clamped to `MAX_RECORD_BYTES`. Test: `before_authentication_only_small_records_are_accepted`. See Q3 for what the cap does and does not bound. |
| M-3 / R-MB2-20 (handle scoped to its export) | **Resolved as ruled** | Handle v2 is 50 bytes: `ver|key_id|dataset[16]|export_id u32 BE|inode u64 BE|gen u32 BE|mac[16]`. The MAC covers the first 34 bytes and so covers the export id. `export_id = SHA-256("nerofs-export-id-v1" || name)[0..4]` BE. `ExportTable::new` refuses id collisions. `decode_handle` returns `Stale` for `export_unknown`, `export_not_visible_to_zone` and `export_dataset_mismatch`, each with a rate-limited `event="handle"` audit. Policy is taken from the handle's export. The subtree residual is documented in section 7.1. `decode_handle` has no production caller yet: MB-2b must route every handle through it, and not through `HandleKeys::open` directly. |
| M-4 (anon uid/gid 0) | **Resolved** | `validate_exports` refuses `anon_uid == 0 || anon_gid == 0`, with tests. CONFIGURATION documents anon ids of at least 1. |
| AC5 (MNT audit) | **Resolved** for the audit. **Accept** the deviation for the reply matrix | `mnt_decisions_are_audited_with_the_reason_and_the_squashed_identity` captures events and asserts `zone_not_allowed`, `no_such_export` and allow with uid/gid 65534. The exact-reply matrix is still checked in memory and not over a real socket. I recommend accepting that: the wire path is already covered end to end by the socket tests of the driver and of rpcbind/MNT. |
| AC9 (documentation) | **Resolved** with one leftover | PC-1 (v2, STALE), PC-81 (the NOENT deviation), TM-MP-03 and TM-RP-01 (IP-only) are fixed. Leftover: the TM-AC-03 row still says "46-byte handle" in front of the round-1 note (N-1). |
| Fuzz re-run on the final commit | **Resolved** | Run on 7afd4c1 for 10 minutes per target, with no crash: rpc_call 6.3M, mount3_args 63.3M, rpcbind_args 44.7M executions. `config_decode` was not extended, which is acceptable because it has no new parser surface. |

### Low and Info items from round 0

- L-1 (atomic creation of secret files): **Resolved.** The new `secure_file::create_private_file` writes a temp file with mode 0600 and `create_new`, fsyncs it, uses `hard_link` (which gives no-replace semantics, with `AlreadyExists` mapped to `AlreadyExisted`), unlinks the temp file and fsyncs the directory. The key file and `dataset-id` both use it.
- L-2 (hardening the key-file read): **Resolved.** `read_private_file` refuses a directory that is group- or world-writable, opens with `O_NOFOLLOW` (where ELOOP means a symlink), and checks `is_file`, owner == euid, `mode & 0o077 == 0` and a size limit.
- L-3 (root squash used only in tests): **Resolved.** MNT uses `Principal::squash`, and `audit_mount` logs the squashed uid and gid.
- L-4 (log volume driven by a peer): **Resolved** for the warning paths. The `full_log` limiter covers "mount list is full", and the handle-stale audit is rate-limited. Residual: MNT allow events are still not limited. They are one per successful MNT and bounded by the connection limits. Accept.
- L-5 (`BlockingGate` has no per-connection share): **Recorded** as an MB-2b obligation in R-MB2-26. Fine.
- L-6 (GETADDR address): **Resolved.** The address is the endpoint's bound IP unless that IP is unspecified, in which case the connection's local IP is used. `publish_ports` fills it in, and a test covers both cases.
- L-7 (verifier flavour not checked): **Deferred to MB-4** under R-MB2-26. Accept.
- L-8 (documentation drift): **Resolved**, except for N-1.
- L-9 (test gaps): **Resolved.** There are new XDR property tests for i32, fixed opaque and arrays, the driver tests above, and the export and handle tests.
- I-1 (signal handlers installed after the dataset open): **Resolved.** The handler is now installed before `NfsStack::open`.
- I-2, I-3, I-4: **Accepted as is**, as the implementer proposed. I agree.
- Concern 8 (clean shutdown leaves nothing to replay): **Resolved.** `a_shutdown_after_fresh_writes_leaves_nothing_to_replay` runs 20 mkdirs through the running server, stops it, opens the redb engine alone, asserts `applied_lsn == vfs.last_lsn()`, then reopens and resolves `d19`.

### Golden vector, recomputed independently

I recomputed it with .NET `HMACSHA256` and `SHA256`, not with the project's code. Inputs: key `00..1f`, label `"NeroFS NFS handle v2"` as the implementation uses it, key id 7, dataset `d5` x 16, export `0x11223344`, inode `0102030405060708`, generation `0a0b0c0d`, signed length 34.

- MAC, truncated to 16 bytes: `ac110a335b4cc3af36c32492699b0d1d`. This **matches** `GOLDEN`.
- Export ids: proj `6ca5c8b9`, pub `04e3c59f`, tank `288872f9`. These **match** the test.
- The round-0 v1 vector (`437e43e9e4c23ff5aaa7aa9d158c73b1`) also still matched when checked. The ZeroInode test now re-signs bytes 22..30 with `HandleKeys::mac`, so it really reaches the zero-inode branch instead of failing on the MAC.

### Regressions

None functional found. I checked these points:
- The decoder's `set_max_record` runs before every push and reads the current authentication state. A cap lowered by mistake after authentication is not possible, because the state only moves from false to true.
- `completed_records` is a monotonic u64.
- Dropping the record before `send` does not change the order of replies, because the writer still serialises them.
- The `ExportTable::new` error is propagated at start.
- `encode_handle` and `split_handle` agree on offsets 18..22, 22..30, 30..34 and 34..50.
- The bit-flip test over the export bytes 18..22 proves the MAC covers them.

New minor observations, none blocking:
- **N-1 (Low, documentation):** the TM-AC-03 row still opens with the stale "46-byte handle" text before the round-1 note. Rewrite the row and do not just append to it.
- **N-2 (Low, documentation):** TM-MP-02 presents the 8 KiB pre-auth cap as the memory control. It is a filter and not a boundary (see Q3 (a)). The binding bound is drop-before-send plus the connection and in-flight limits. Say so.
- **N-3 (Info):** after a crash, a temp file `.{name}.tmp{pid}` from another pid can stay in the directory and hold unused key material, mode 0600. On start, remove any stale `.{name}.tmp*` that the euid owns, or document the leftover.
- **N-4 (Info):** `hard_link` needs a filesystem that supports hard links (FAT, some FUSE and some network filesystems do not). The error is fail-closed. Document it next to the secure-file requirements.
- **N-5 (Info, part of the subtree residual):** renaming an export invalidates all its handles (they become STALE). Reusing an old name for a new export of the same dataset makes old inode handles valid under the new export's policy. Add one sentence to the section 7.1 residual.
- **N-6 (accepted deviation):** the export-id collision is refused at start, not by `check`. Moving it into `check` would be friendlier to operators. Optional.

### Q3: is "a MNT succeeded" the right definition of authenticated?

**For MB-2a alone: acceptable. As written for MB-2b: not acceptable. This is the blocking condition for MB-2b.**

(a) **What MNT proves.** A MNT that succeeds proves only that the peer's address is in a zone that sees the export. The gate already proved the zone, and AUTH_NULL MNT is accepted. EXPORT discloses the names. So any peer that passes the gate can authenticate with one 40-to-100-byte call and lift the cap. The 8 KiB cap is therefore a filter against a peer that does nothing, not a security boundary. The real memory bound is drop-before-send plus the connection, in-flight and record limits. This is consistent with MB-1, where R-MB1-11 lets the handler decide what authenticated means and the pre-auth window exists to shed peers that prove nothing. It should still be stated (N-2).

(b) **The NFS connection never sends MNT.** A Linux client mounts over its own connection to mountd, then opens a separate connection to nfsd. It reconnects that one on its own, after a server restart, the 1800 s post-auth idle close, a write deadline close or a network blip. On that connection the only path to authenticated is R-MB2-9's MB-2b clause, "the first NFS procedure with a valid handle succeeded". R-MB2-21 does not mention that clause.

(c) **The concrete failure in MB-2b if nothing changes.** On reconnect, sunrpc retransmits its pending requests in order, and writeback often makes the first record a WRITE of up to wsize (1 MiB by default). That record is over 8 KiB on an unauthenticated connection, so it is refused at its fragment header and the connection is closed. The client reconnects and retransmits the same WRITE, again and again. A `hard` mount hangs for ever and a `soft` mount gets EIO. That is a livelock caused by the server, and it is easy to hit (restart the server during a `dd`).

**Required amendment (record now, implement in MB-2b):**
1. R-MB2-9 and R-MB2-21: any NFS procedure whose file handle passes `decode_handle`, meaning the MAC is good and the export exists and is visible to the zone, authenticates the connection and lifts the cap. The code already ties the cap to `ctx.is_authenticated()`, so this is a ruling and wiring change.
2. An oversized first record on an unauthenticated connection must not be refused blindly at the header. Admit it if its first fragment's prefix, within the first 8 KiB, parses as an RPC call to program 100003 v3 with an `nfs_fh3` that passes `decode_handle`. Then authenticate and raise the cap for that record. Otherwise close. An alternative is to replace the per-connection pre-auth cap with a process-wide pre-auth byte budget. Either is acceptable, but the ruling must pick one.
3. MB-2b test: a client reconnects after a server restart and its first record is a 1 MiB WRITE carrying a valid handle. It must succeed without a MNT on that connection.

**MB-1 parallel.** MB-1's gate admits by address only, and the pre-auth window exists for "proved enough". For NFSv3 the strongest proof NeroFS has is possession of a valid MAC handle for an export the zone can see. MNT success is weaker, because the address alone earns it. So defining authenticated by handle possession is both more correct and what avoids (c).

### Open items

1. **Blocking for MB-2b (not for MB-2a):** amend R-MB2-21 and R-MB2-9 as in Q3: valid handle means authenticated, an admission path for an oversized first record (or a process-wide budget instead), and a reconnect test with a 1 MiB WRITE. MB-2b must also route every handle through `decode_handle`.
2. **Low:** N-1 (the stale TM-AC-03 text) and N-2 (the TM-MP-02 wording: the cap is a filter, not a boundary).
3. **Ruling needed:** accept the AC5 exact-reply matrix being tested in memory and not over a real socket. I recommend accepting it.
4. **Info:** N-3 (stale temp files), N-4 (`hard_link` support), N-5 (rename and reuse of export names in the residual), N-6 (collision check in `check`, optional). Previously accepted or deferred: L-4 residual, L-5 and TM-RP-01 (MB-2b), L-7 (MB-4), I-2, I-3, I-4.
