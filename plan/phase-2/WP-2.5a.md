# WP-2.5a — Quotas: usage counters, limits, out-of-quota error, space admission

- Step: 2.5 (`plan/phase-2/PHASE-2-PLAN.md` §2.2, WP-2.5a)
- Branch: `wp-2.5a-quotas`, cut from `main` after WP-2.4c merges
- Tags: `integrity`
- Gates: G1, G2 (independent integrity review), G3, **G4**; G5 smoke for the new decoder
- Rules bound here: `PC-66`, `E5` (quota half), `TM-DS-01`, `T-C1`, `T-C2`, `T-P1`, `T-F1`,
  `ADR-0014` D5 (logical bytes) and D9 row 1 (quotas work without domain keys), `Q2-10`,
  `R-1.5-10`/OQ-5 (space admission)
- Document status: **Implemented**, lab run and merge pending. Written against `main` `2b89d8f`
  (before WP-2.4c); §3.5, §5, §6 and §8 item 6 were corrected to the code. Review:
  `reports/reviews/wp-2.5a-g2.md`; evidence: `reports/e5-snapshot-quota.md`.
- **Owner decision (2026-12-22, project thread): option A of §2.1**, logical size charged to the
  owner, snapshot-held data excluded and reported apart. This is the owner agreement on charging
  rules that PHASE-2-PLAN asks of this brief. The detailed rules Q1–Q11 (§2.2) apply that choice and
  are proposed rulings.

## 1. Goal

1. Exact usage counters (bytes and inodes) per dataset, uid and gid, written in the same journal
   record as the operation that changes them, so that recovery cannot drift.
2. Hard limits per dataset, uid and gid, refused before anything is logged with a new
   `ErrorKind::QuotaExceeded` (`NFS3ERR_DQUOT`); never a short write.
3. Physical space admission: a write that the data plane has no room for is refused with `NoSpace`
   instead of being acknowledged and then failing the dataset at apply time (OQ-5 of `WP-1.5.md`
   assigned this to the quota WP).

Out of scope: soft limits and grace periods, default per-user limits, directory/project quotas,
CLI/REST (Phase 4), NFSv4 `quota_*` attributes and SMB quota information (their adapters), identity
mapping (Phase 3), warnings and metrics endpoints.

## 2. Charging rules (how space is counted)

Quotas are administrative limits: they let whoever runs a NeroFS server see and cap how much space a
dataset, user or group takes. They have nothing to do with billing or payment. "Charge" is used here
in the usual file system sense, "count against the usage of", as in `PHASE-2-PLAN.md`.

### 2.1 Options

| | A. Logical size, snapshots reported apart (**chosen**) | B. As A, but snapshot-held data counts against the dataset limit | C. Allocated space |
|---|---|---|---|
| Sparse 10 GiB file holding 1 MiB | charges 10 GiB | charges 10 GiB | charges about 1 MiB |
| Exact after a crash | yes: a pure function of the metadata | yes, but needs per-snapshot accounting from WP-2.5c | no: object-plane extents exist only after the carve, and Native File Mode blocks belong to the host |
| Known before the write is acknowledged | yes | yes | no: limits can be overshot |
| Deleting a file frees quota | always | not while a snapshot holds it | depends on snapshots and packing |
| Conflict with accepted decisions | none | plan text proposes "not charged to users"; dataset level is open | contradicts `ADR-0014` D5 "Quotas charge logical bytes"; needs an ADR amendment |

What others do (read 2026-12-22):

| System | Rule | Source |
|---|---|---|
| NTFS | A sparse file is charged at its nominal size; later writes into it cannot exceed the quota because the space was already charged | [Microsoft, Sparse Files and Disk Quotas](https://learn.microsoft.com/cs-cz/windows/win32/fileio/sparse-files-and-disk-quota) |
| JuiceFS | File length aligned to 4 KiB, charged to the inode's uid/gid, once per inode for hard links; `EDQUOT`; counters synchronised asynchronously, so not exact | [JuiceFS storage quota](https://juicefs.com/docs/community/guide/quota) |
| OpenZFS | Charged to the file owner in allocated space (as `du` and `ls -s`); user quota enforcement may lag by several seconds. `quota` includes snapshots and descendants, `refquota` does not | [zfsprops(7)](https://github.com/openzfs/zfs/blob/master/man/man7/zfsprops.7) |
| CephFS | Directory quotas; enforcement is cooperative and imprecise; data held only by snapshots does not count | [CephFS quotas](https://docs.ceph.com/en/squid/cephfs/quota/) |
| Linux VFS quota | Space and inodes per owner; `chown` moves the charge and can fail; `CAP_SYS_RESOURCE` ignores hard limits | [quota.rst](https://www.kernel.org/doc/Documentation/filesystems/quota.rst), `fs/quota/dquot.c` (`__dquot_transfer`, `ignore_hardlimit`) |

Why **A**: it is the only option that can be recomputed from metadata alone, which is
what E5 ("counters equal a full recount") tests, and it needs no ADR change. Its cost: a user with
sparse files (VM images) reaches the limit before the disk does.

### 2.2 The rules

`charge(inode)` depends only on the stored inode record and its `X` rows:

- `inodes = 1` for every inode of every type, the root directory included.
- `bytes = data + xattrs`, where `data = size` for `FileType::Regular` and **0** for every other
  type (a directory's `size` is its entry count, not bytes), and `xattrs = Σ (name_len + value_len)`.

| # | Case | Rule |
|---|---|---|
| Q1 | Who pays | The dataset, the inode's current `uid` and its current `gid`, each for the full charge. The caller is irrelevant: root writing into a user's file charges the user |
| Q2 | When | When the operation is logged, including `volatile` writes; so the error arrives on the WRITE, not on COMMIT |
| Q3 | Hard links | Once, whatever `nlink` is; LINK changes no counter |
| Q4 | Sparse files, holes | Full logical size. `punch_hole` gives nothing back; `allocate` and an extending `setattr` charge the growth; a write inside the current size is free |
| Q5 | Xattrs | Charged, because 256 KiB per inode (T-O4) would otherwise be free storage |
| Q6 | ACLs, symlink targets, names, labels | Not charged as bytes; bounded per inode (T-O3, T-O5), so the inode limit bounds them |
| Q7 | `chown`/`chgrp` | Moves the whole charge (bytes and inode) to the new owner or group and is refused if that subject would exceed its limit |
| Q8 | Open-unlinked files (PC-7) | Charged until `ReclaimOrphan`, at last close or at recovery |
| Q9 | Snapshots (WP-2.5c) | Data held only by a snapshot is charged to nobody; it is reported apart as physical usage. A restore may leave a subject over its limit |
| Q10 | Compression, dedup, encryption overhead, remote copies | Never change a charge (`ADR-0014` D5: no quota oracle) |
| Q11 | Root | uid 0 and gid 0 are counted, but a limit on them is refused (`InvalidArgument`). No caller bypasses a limit; an administrator raises it |

Enforcement: an operation is refused when, for any charged subject, its **net** delta is positive
and `used + delta > limit`, for bytes or inodes. A zero or negative delta always passes, so a
subject over its limit (limit lowered, restore) can still delete, truncate and overwrite. A limit
of 0 means nothing is allowed; no limit is the absence of the limit, not 0.

`statfs` keeps reporting physical space (`Q2-10`). RFC 1813 FSSTAT says of `abytes` and `afiles`
that they do not reflect any quota system of the server
([Open Group text](https://pubs.opengroup.org/onlinepubs/9629799/NFSPROC3_FSSTAT.htm)). This departs
from the DittoFS behaviour recorded as R-019 (quotas shown through filesystem statistics,
`research/reverse-specs/dittofs-product-spec.md`): record it as a known difference; usage is read
through the API of §5.

## 3. Mechanism

### 3.1 One choke point

`Vfs::log` (`vfs/ops.rs`) is the only path by which a running dataset appends a record, always under
the mutation lock. Quota code lives there, not at the call sites:

1. If accounting is off, behave exactly as today.
2. `charge_delta(view, &record)` (new `vfs/quota.rs`) walks `engine_effects(&record)`. For each inode
   id with a `PutInode`, `DeleteInode`, `PutXattr`, `DeleteXattr` or `DeleteAllXattrs` effect it
   takes the charge before (from the view) and after (from the effects) and sums per subject.
   Working from effects, not record variants, covers the WP-2.4c kinds and later ones for free.
3. If every subject's delta is zero, log the record **unwrapped**, as today (overwrites, `chmod`,
   LINK, a RENAME that replaces nothing).
4. Otherwise check limits, return `QuotaExceeded` before the journal append, or build the
   post-images and log `Record::Charged` (§4.2).

Consequences: the quota error comes after every permission, name, lock and size check of R-MB3-9.
An `Alloc` record may precede a refused create; that only skips an inode id, as any failed create
does. An 8 MiB write is refused whole.

The `X` rows of an inode are read only when its owner changes, it is removed, or the record touches
its xattrs. Their charge needs no domain key: for an encrypted row it is
`sealed_len - NFDV_HEADER_LEN(44) - tag(16) - 7`, for a plain row `len - 7` (`XattrValue` framing is
7 bytes, `pad_bucket = 0`). Put this in one helper beside `XattrValue` with a test against
`encode`/`seal_domain_xattr`; refuse shorter rows as `Corrupt`.

### 3.2 Reading counters

`Q` rows go through the overlay like any key, so `View::get(quota_key(..))` returns the newest
logged value; there is no second in-memory ledger to keep in step. Do not add a cache in this WP;
measure in WP-2.6 (T-B1, T-B3 with accounting on and off) and report the cost.

### 3.3 Apply and recovery

- `check_preconditions` recomputes `charge_delta` against the state before the record and requires,
  when accounting is on, that a `Charged` record's usage rows equal stored + delta, and that an
  **unwrapped** record has a zero delta. When accounting is off, `Charged` is a
  violation. A drift is `Corrupt`, as for link counts. Limits are **not** re-enforced at apply: an
  acknowledged record must always apply.
- Usage rows and the inode image are committed in one engine transaction with the applied LSN, so a
  replay neither skips nor double-counts.
- Recovery appends `ReclaimOrphan` directly to the journal (`reclaim_orphans` in `recovery.rs`), not
  through `Vfs::log`. It must build the `Charged` form with the same helper.

### 3.4 Turning accounting on and off

Off by default; format flag `INCOMPAT_QUOTA = 1 << 4` in `F` (bit 3 went to
`INCOMPAT_ACL` in WP-2.4c). It is `incompat` because an older binary would change inodes without
changing counters.

`Vfs::set_quota_accounting(on)` follows `switch_profile`: take the mutation lock, `make_durable`,
`run_checkpoint(true)`, log `SetQuotaAccounting`, `make_durable`, `run_checkpoint(true)`, then store
the in-memory flag. The effect `RebuildQuota(on)` deletes the usage rows and, when on, recounts from
`I` and `X` inside the write transaction in 1 024-row batches. Turning it on while already on is the
**repair** path: recount, limits kept. Turning it off removes the usage rows, and is refused while
any limit is set. Mutations wait for the scan; document this and measure it at 1M files in WP-2.6.

### 3.5 Space admission (OQ-5)

Separate from accounting and active even when it is off. The draft checked the data plane only, for
writes only. The review showed that journal and metadata can fill first, and that then the dataset
does not open again. The rule is now (`vfs/admit.rs`, `STORAGE_ENGINE_DESIGN.md` §9):

- Before a record is logged, journal, metadata and data must each have room for it and for everything
  logged and not yet applied, in bytes and in file slots, and keep a reserve (1/16, at most 64 MiB and
  1 024 slots per file system). Else `NoSpace`, before the append.
- Removals and most attribute changes are never refused; they may use the reserve.
- Before a refusal the backlog is applied and checkpointed and the journal retired, so the answer
  rests on real figures.
- Room inside the metadata file counts for small rows only, because large ones need it in one piece.
  The file is compacted at open when its file system is nearly full.
- Object plane: a write counts its new bytes and their framing, twice on the host, and leaves some room to
  collections (WP-2.6); what the carve pass stores beyond that has to fit when it runs. Data that was acknowledged is stored even above the configured tier
  limit.

- `VfsOptions::space_admission: bool` (default `true`) and `min_free_bytes: u64` (default 0).
- The host is asked again after 1 s on `Clock::monotonic()`, and for every change below 1 GiB.
- Residual: other writers on the host file system can still take the space, so the sticky failure
  of R-1.5-10 stays as the last resort. In-place overwrites on a full Native File Mode disk are also
  refused; G2 should confirm that trade.
- `object_local_tier_capacity_backpressure_nospace` asserted that a full tier refuses to open again.
  `object_full_tier_refuses_writes_but_keeps_what_was_acknowledged` replaces it and asserts the
  opposite.

## 4. Frozen wire layouts (all integers big-endian)

### 4.1 `Q ‖ row_kind[1] ‖ subject_id[8]`: usage and limits in separate rows

Usage follows the namespace (a snapshot restore recounts it); limits are current policy and stay as
they are. They therefore never share a value (requirement of the WP-2.5c brief). `row_kind` is the byte
`quota_key` calls `subject_kind`: low bits 0 = dataset (id 0), 1 = uid, 2 = gid; bit 7 set = limits.
So usage is `0x00..=0x02` and limits are `0x80..=0x82`; any other value is `Corrupt`. For uid and gid
the id is at most `u32::MAX`; `u64::MAX` stays reserved for a later default limit.

```text
QuotaUsage  v1 (32 bytes): version(1)=1 | reserved(7)=0 | bytes(16) | inodes(8)
QuotaLimits v1 (32 bytes): version(1)=1 | flags(1) | reserved(6)=0 | bytes(16) | inodes(8)
flags: bit 0 = byte limit set, bit 1 = inode limit set; an unset limit is stored as 0
```

- Byte counters are `u128`: with files up to 2^63 - 1 bytes, three sparse files overflow a `u64`.
- A uid or gid usage row at zero is deleted; the dataset usage row always exists while accounting is
  on. A limits row exists only while at least one limit is set (`flags != 0` is a decode check).
- On encrypted datasets both values are sealed with `seal_meta_value` (`NFMV`, AAD = key). Uids and
  gids are visible in the key; counters and limits are not.

### 4.2 Journal kinds (range `0x0140..=0x014F`)

| Kind | Name | Body |
|---|---|---|
| `0x0140` | `KIND_SET_QUOTA_ACCOUNTING` | `on(1) ‖ dataset(16) ‖ stamp(26) ‖ default_domain(16)` (the layout INIT and SET_PROFILE use); the `F` post-image, differs only in `INCOMPAT_QUOTA` |
| `0x0141` | `KIND_SET_QUOTA` | `row_kind(1) ‖ subject_id(8) ‖ present(1) ‖ QuotaLimits(32)` if present; `row_kind` in `0x80..=0x82`; `present = 0` removes the limits |
| `0x0142` | `KIND_CHARGED` | below |

```text
CHARGED = outer header (22, equal to the inner record's domain_id and key_epoch)
        | inner_kind(2) | rows_len(4) | rows | inner_payload (to the end: a complete v3 payload)
rows    = count(1) | count × (row_kind(1) | subject_id(8) | present(1) | QuotaUsage(32) if present)
```

`rows` is `NFMV`-sealed on encrypted datasets with `meta_aad_key(KIND_CHARGED, domain_id, key_epoch)`.
Strict decode: `1 <= count <= 8` (5 is the most an operation needs today: dataset, two uids, two
gids); usage kinds only; rows strictly ascending by `(kind, id)`; the dataset row listed with
`present = 1`; `present` is 0 (row deleted, usage zero) or 1; no trailing bytes in `rows`; `inner_kind` is a VFS kind that touches inodes, never `CHARGED`,
`SET_QUOTA*`, `INIT`, `ALLOC`, `SET_PROFILE` or `REMOTE_*`; inner and outer encryption flags equal.
The check on `inner_kind` comes before the recursive decode, so nesting depth is 1.

A wrapper, and not new fields on the existing records, because their v3 layouts are frozen and
WP-2.5a may add kinds only in its own range (PHASE-2-PLAN §6 rule 1).

## 5. Interfaces

```rust
// nerofs-core::error
ErrorKind::QuotaExceeded            // "quota exceeded"; NoSpace now means the device only

// nerofs-metadata::quota (new), re-exported by schema
pub enum QuotaSubject { Dataset, User(u32), Group(u32) }
pub struct QuotaUsage  { pub bytes: u128, pub inodes: u64 }                 // encode / decode
pub struct QuotaLimits { pub bytes: Option<u128>, pub inodes: Option<u64> }  // encode / decode

// nerofs-vfs::record
Record::SetQuotaAccounting { on: bool, format: FormatRecord }
Record::SetQuota { subject: QuotaSubject, limits: Option<QuotaLimits> }
Record::Charged { rows: Vec<(QuotaSubject, Option<QuotaUsage>)>, inner: Box<Record> }
EngineEffect::{PutQuotaUsage, DeleteQuotaUsage, PutQuotaLimits, DeleteQuotaLimits, RebuildQuota(bool)}

// nerofs-vfs::vfs::quota: administrative calls, no Principal (as switch_profile)
Vfs::set_quota_accounting(&self, on: bool) -> Result<()>
Vfs::set_quota(&self, subject: QuotaSubject, limits: QuotaLimits) -> Result<()>
pub struct QuotaStatus { subject: QuotaSubject, usage: QuotaUsage, limits: QuotaLimits }
Vfs::quota_accounting(&self) -> bool
Vfs::quota(&self, subject: QuotaSubject) -> Result<QuotaStatus>
Vfs::list_quotas(&self, after: Option<QuotaSubject>, limit: usize) -> Result<Vec<QuotaStatus>>
                                                          // merges both row sets
Vfs::verify_quotas(&self) -> Result<Vec<QuotaMismatch>>   // full recount, changes nothing
```

With accounting off, `set_quota`, `quota`, `list_quotas` and `verify_quotas` return `InvalidConfig`.
`Vfs` does not authenticate these callers; the Phase 4 API must, and per-user usage must not be
shown to other tenants (TM-XT-04).

Error mapping (`PC-66`): `QuotaExceeded` → `NFS3ERR_DQUOT` = 69 in `nfs3.rs` (`status_of` and its
table test). For Phase 3/5 record in `PROTOCOL_COMPATIBILITY.md`: `STATUS_DISK_FULL` is the SMB answer
to prefer. Samba maps `EDQUOT` to it with the comment "Windows apps need this, not
NT_STATUS_QUOTA_EXCEEDED" (`source3/lib/errmap_unix.c`). That resolves the `UNVERIFIED` note on the
strength of Samba, not of a Windows test.

## 6. Files

| File | Change |
|---|---|
| `nerofs-core/src/error.rs` | new kind, name, uniqueness test; `NoSpace` doc |
| `nerofs-metadata/src/quota.rs` (new), `lib.rs`, `schema.rs`, `schema_crypto.rs` | codec, xattr charge helper, `INCOMPAT_QUOTA`, `with_quota`/`has_quota`, `schema::tests::constants` |
| `nerofs-vfs/src/record.rs` | three kinds, codec, `validate`, `effects`, `record_domain_and_epoch`, kind gate in `decode`, unknown-reserved-kind test bumped to `KIND_WP25A_START + 3` |
| `nerofs-vfs/src/vfs/quota.rs` (new) | `charge_delta`, limit check, recount, public API |
| `nerofs-vfs/src/vfs/ops.rs` | `log` only (§3.1, §3.5) |
| `nerofs-vfs/src/vfs/admit.rs` (new), `nerofs-core/src/space.rs` (new) | space admission (§3.5) |
| `nerofs-journal/src/{dir,journal}.rs`, `nerofs-storage/src/{native,object/tier}.rs`, `nerofs-metadata/src/{engine,batch,redb_engine}.rs` | free room of each store; ending a journal segment; reusable bytes and compaction at open |
| `nerofs-vfs/src/data_object.rs` | cost of an edit, merged writes |
| `nerofs-vfs/src/vfs/{overlay,apply,recovery,mod}.rs` | see pitfalls; options; accounting flag |
| `nerofs-vfs/src/model.rs`, `model/opgen.rs` | counters and limits in the reference model; `SetQuota` and quota-hitting operations at ≥ 5 % weight |
| `nerofs-nfs/src/nfs3.rs` | `DQUOT` |
| `fuzz/fuzz_targets/quota_record.rs` (new), `fuzz/Cargo.toml` | decoder target; `schema_v2_value` and `vfs_record_v2_decode` reach the new types |
| docs | `METADATA_ENGINE_DESIGN.md` §3 (`Q` row, flag), `PROTOCOL_COMPATIBILITY.md` (PC-66), `THREAT_MODEL.md` (TM-DS-01, TM-XT-04), `TESTING_STRATEGY.md`, `USER_GUIDE.md` ("No quotas" line); `CHANGELOG`, `PROJECT_STATUS`, `LEDGER` by the controller |

Pitfalls found in the code:

1. **`recovery::scan` matches record variants to build `removed`.** If it does not look inside
   `Charged`, a charged `Unlink`, `Rename` or `ReclaimOrphan` is missed and replay runs in the wrong
   `ApplyMode`. Add `Record::inner()` (self, or the wrapped record) and use it there and in
   `overlay::data_ops`.
2. `overlay::engine_effects` and `record::encode_unchecked` special-case `Record::Write` to avoid
   copying data; a wrapped write must keep that path.
3. Range effects are applied outside `effect_kvs` in **two** places, `apply_batch` and
   `apply_engine`; `RebuildQuota` needs both, plus the read-only open, which builds overlay values
   with `rebuild_casefold_kvs`.
4. `overlay::charged` (memory accounting, unrelated to quotas) must count the rows and the inner
   record. Name the new code `quota_*` or `charge_delta` to keep the two apart.
5. `SetProfile`'s precondition compares the other `incompat` bits with the stored ones, and
   `switch_profile` starts from the stored `F`, so the flag survives a profile switch; test it.
   `initialise` writes `Init` and `SetProfile` before accounting can be on.
6. `check_replay_limit` and the `Pending` queue go through `data_ops`; no change once 1 is done.

## 7. Work order

1. `ErrorKind::QuotaExceeded` and mappings. 2. `QuotaUsage`, `QuotaLimits`, helper, flag, golden bytes, fuzz
target. 3. Record kinds and effects. 4. `charge_delta`, recount, apply checks, recovery.
5. `Vfs::log` enforcement and the public API. 6. Model, property, crash and SIGKILL suites. 7. Space
admission. 8. Docs, G2, lab ritual (`HANDOVER.md` §3). Steps 1–3 do not touch `ops.rs`.

## 8. Acceptance criteria

Tests live in `crates/nerofs-vfs/src/vfs/tests/wp25a.rs` unless noted, on `SimData` and `ObjectData`,
encrypted and not.

1. **Rules.** One test per row Q1–Q11 (Q9: only that no snapshot hook charges anything; WP-2.5c adds
   the rest), and one per operation: create, mkdir, symlink, mknod, link, write (extend, overwrite),
   setattr (grow, shrink, chown, chgrp, both), allocate, punch_hole, setxattr (new, replace),
   removexattr, unlink (last, not last, open), rename (plain, replacing, casefold), rmdir, close of an
   orphan, and the WP-2.4c create-with-ACL and setattr-with-ACL records.
2. **`sec_quota_enforce` (TM-DS-01, PC-66).** At the limit exactly: accepted; one byte or inode over:
   `QuotaExceeded`, `last_lsn` unchanged, no byte written, counters unchanged. Dataset, uid and gid
   limits each refuse alone. Over-limit subjects can still delete, truncate, overwrite. NFS replies
   `NFS3ERR_DQUOT` end to end for WRITE (UNSTABLE and FILE_SYNC), CREATE and SETATTR.
3. **`quota_recount_after_crash_t_c1`.** ≥ 10,000 simulated crash points over the mixed workload with
   ≥ 1,000 points for each new kind in flight, counted by the harness; `verify_quotas()` is empty
   after every recovery (E5).
4. **`quota_sigkill` (T-C2).** ≥ 1,000 SIGKILLs of the full stack on lab ext4, recount equal each time.
5. **T-P1** with counters and limits in the model: 10,000 × 60 and 10,000 × 400 operations, per plane
   and encryption setting; usage of every subject compared after each step.
6. **Accounting switch.** On over an existing tree equals a hand count; crash points across on, off
   and repair; a deliberately altered `Q` row is reported by `verify_quotas`, makes the next charged
   record `Corrupt`, and is fixed by repair after reopen (accepted in the review, M-2: a damaged row
   while a `Charged` record for it is still unapplied keeps the dataset closed, as any damaged row); the flag survives `switch_profile`; a
   binary without the bit refuses the dataset (stamp test).
7. **Fail closed.** A hand-built unwrapped record with a non-zero delta, a `Charged` record with a
   wrong row, unsorted or duplicate rows, a nested `Charged`, and a mismatched outer header are all
   refused.
8. **Space admission.** On a full tier or disk the write returns `NoSpace`, the dataset stays
   writable, and deleting and checkpointing (plus GC on the object plane) lets writes resume; pending
   unapplied bytes count.
9. Golden bytes for both rows and the three kinds; zero-plaintext scan of sealed `Q` values.
10. Fuzz `quota_record` and `vfs_record_v2_decode` at T-F1 (≥ 10 min on the lab VM, 0 crashes; 60 s in
    CI).
11. Independent G2 review with all Critical and Important findings fixed; evidence started in
    `plan/phase-2/reports/e5-snapshot-quota.md`.

## 9. Contract for WP-2.5c (snapshots)

Agreed with the WP-2.5c brief (its §8): snapshots preserve neither usage nor limits rows;
snapshot-held data is charged to nobody and reported apart; a subject over its limit after a restore
cannot grow but nothing else fails. In addition:

- A restore always runs the `RebuildQuota(true)` effect when accounting is on, and leaves no usage
  row when it is off. `verify_quotas()` is empty after every restore.
- `INCOMPAT_QUOTA` in `F` is current policy, like limits: a restore never rolls it back.
- A restore is one record with its own effects, not a `Charged` record. `charge_delta` cannot
  describe it, so the precondition of §3.3 needs an explicit arm for it.

### 9.1 Erase domains (WP-2.5d)

WP-2.5d part B merged first. Until its purge exists:

- What a sealed domain holds stays counted, because its inodes are still stored. `ERASE` changes no
  counter and is logged unwrapped. The recount at the seal (WP-2.5d §5.4) comes with the purge.
- The replay at open can meet records of a domain that was erased after them, when the metadata was lost or
  comes from an old backup. Without the key it can neither store their attributes nor compute their
  change. From the first such record on it takes usage rows as logged, and at its end it counts
  everything again. A live operation is always checked strictly.
- Every record except a data write is checked before it is logged, before its usage rows are added.

## 10. Risks and open points

| Risk | Handling |
|---|---|
| Cost on growing writes: per record, usage and limits reads for up to three subjects and up to three sealed usage rows (five for `chown`), and the delta is computed twice (log and apply) | Accounting is opt-in; overwrites stay unwrapped; WP-2.6 measures on against off. If too slow, cache rows under the mutation lock; never drop the apply check without a ruling |
| A bug in `charge_delta` turns the dataset read-only at apply | Intended (integrity over availability); the property suite is the defence, and the repair path recovers |
| Native File Mode: a host-side process that writes into the data directory is not counted | Documented residual in TM-DS-01 |
| Sparse-heavy users hit the limit early | Consequence of option A; stated in `USER_GUIDE.md` |
| WP-2.4c changes names or adds effects | Re-check §3.1 step 2 and §6 at the branch point |

Nothing is open for the owner. Rules Q1–Q11 and the mechanism are proposed rulings for the controller
to log in `plan/DECISIONS.md`, with the owner's choice of option A, when the brief is accepted.
