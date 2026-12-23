# WP-2.5d — Erase domains and the erase state machine

- Step: 2.5d (`plan/phase-2/PHASE-2-PLAN.md` §2.5d)
- Tags: `security`, `integrity`
- Gates: G1, G2 (independent security and integrity review), G3, **G4** (T-C4), G5
- Depends on: 2.2b (GC), 2.4c (ACLs), 2.5a (quotas), 2.5b (scrub), 2.5c (snapshots). Merges last of these
- Rules bound here: `ADR-0014` D1, D2, D6 to D9 and acceptance criteria 2 and 3; `Q2-03` to `Q2-06`,
  `Q2-08`, `Q2-09`; `R2-01`; `INV-7`, `INV-8`; `T-O1`, `T-O7`, `T-C4`, `T-B7`
- Status: all steps of §8 are merged (pull requests 11, 16, 31 and 40; `main` = `42fcfc5`), reviewed, and passed the lab.
  Still owed: ten minutes of fuzzing for each of the three decoders of §7.9 on the lab VM (T-F1), and the time of a roll with
  4 096 domains there (T-B7, measured by WP-2.6). No key in the configuration and no command offers an erase yet.
  Findings F1 to F9 describe `main` = `2b89d8f`; part A is based on `a3524e2` (with WP-2.4c). `UNVERIFIED` marks what was not checked.

## 1. Goal

An administrator can make a directory tree, or a whole dataset, permanently unreadable, everywhere:
live data, snapshots, the remote tier, backups and freed blocks. They get a receipt that says what was
proven and when, and never more than that.

**In scope:** dataset and directory domains, nested erase, the state machine, key deletion and key
roll, purge, restore of an old backup, the receipt. A library API with an explicit capability argument.

**Not in scope:** file domains and key rotation (Phase 6), the separate role (Phase 4), CLI,
protocol names, setting holds (Phase 6), replicas (Phase 6), a persisted audit chain (none exists, so
`erase_audit_chain_verifies` is marked Phase 3).

## 2. What the code does today

Found by reading, not reproduced. F1 to F4 are fixed in part A.

| # | Finding | Effect once erase is in use |
|---|---|---|
| F1 | `FlatKeyStore::roll_wek_and_erase_domains` destroys the **new** wrapping key when its commit reports an error. `atomic_write_private` can fail after the rename, in the directory sync | The file on disk needs a key that no longer exists: **the whole dataset is lost** |
| F2 | If the process stops, or the holder is unreachable, between the commit and `destroy_wek`, nothing records that the old key is still alive | Erased data stays readable from backups, with no sign of it |
| F3 | A crash after `create_wek` leaves an unknown key that wrapped every surviving domain; the next roll skips it and never destroys it | Same as F2, for domains erased later |
| F4 | `OpenBaoTransitKeyHolder::destroy_wek` takes 404 as proof. A holder pointed at another server or mount answers 404 for every key. A key whose `deletion_allowed` call was lost cannot be deleted at all | A false `Destroyed`; or a roll that never finishes |
| F5 | `ObjectData::sync_dirty` creates a new manifest with `default_domain()`, and `DataStore::create_empty` has no domain argument | Files in a directory domain would be sealed under the **dataset** key: erasing the directory would erase nothing |
| F6 | `DatasetCrypto` cannot forget a key | `KeysDeleted` could not be reached without a restart (part A adds the call) |
| F7 | Recovery decodes every record above `min(K, V)`; decoding needs the domain key | Deleting a key too early makes the dataset impossible to open |
| F8 | `rename` compares the moved directory's own domain with the target's | A domain root cannot be renamed, not even inside its parent directory |
| F9 | `apply_rebuild_casefold_index`, `rebuild_casefold_kvs` and the profile preflight open every name | A profile switch fails while an erased domain is not purged |

None is reachable in production today: no caller of the key store exists outside tests, and no
directory domain can be created. F1 to F3 are the reason why part A does not wait for part B.

## 3. Part A: foundations (written)

### 3.1 Key store (`nerofs-security/src/keystore.rs`, `nerofs-core/src/crypto/keystore.rs`)

- Two steps: `delete_domain_keys` (`KeysDeleted`) and `roll_wek` (`Destroyed`). One roll serves every
  deletion since the previous one (`Q2-05`). The old combined call remains and uses both.
- `NFKB` version 2 ends with a BLAKE3 MAC over the whole file, under the `K_ds` subkey `nerofs-dataset-keystore-v1`.
  Tombstones and epochs prove an erase; one flipped bit in them could end in a false `Destroyed`. So `open` needs the
  key holder. Version 1 was never used outside tests and is refused. The MAC does not detect an old copy.
- New `NFKS` record kind 4, `RetiredWek`: an earlier epoch whose destruction is not confirmed. An entry goes only on
  confirmation. Older binaries refuse the kind.
- New kind 5, `InterruptedWek`: the epoch a roll is about to create, committed **before** creating it and removed by the
  commit that makes it current. After a crash the entry stays, and its number is never used again, since a delayed
  create request may still arrive. In a *copy* taken during a roll it is the epoch the real store uses, and nothing in
  the file tells the two apart. So it is never destroyed automatically while the holder has it; once a later roll
  passed it, it keeps erases at `KeysDeleted` until `destroy_interrupted_weks`, by which the caller states that this is
  the store in use. A roll that fails without a crash destroys its own epoch at once,
  also after an unclear create error, but never after `AlreadyExists`.
- Every newly wrapped key is unwrapped and compared before it is committed. `create_domain` first proves the holder.
- A decoded copy (`decode_snapshot`) is read-only: it cannot roll or destroy.
- `destroy_retired_weks` retries. It first unwraps the current `K_ds` with the same holder (F4), then writes
  the store again in full: a rename seen at open may not be durable, and a power loss could bring back the
  file that needs the old epoch. `open` does the same before it returns, or a retried deletion could report
  `KeysDeleted` from a tombstone that a power loss then takes away.
- An open store holds an exclusive lock (`keystore.lock`; `weks.lock` for the local sealed holder) and cannot be cloned. A second writer with old
  contents would bring back a destroyed epoch and lose every key.
- `RollOutcome` separates "the roll is committed" from "everything is destroyed". `all_destroyed` covers every
  outstanding epoch, not only the last one; a destroy failure is part of the outcome, so nobody rolls twice.
- A failed commit destroys nothing and blocks the store until it is reopened (F1).
- OpenBao removes a key in two writes, its policy and then the archive with the key bytes (seen on
  OpenBao 2.7.4 with `scripts/openbao-lab.sh`). After a failure between them the key looks absent. `destroy_wek` therefore
  creates an absent key again and deletes it, and confirms only a deletion that succeeded in the same call.
- A roll refuses when the holder has the next epoch and the store does not know it: the store is an old copy.
  Limits: a copy so old that its next epoch is destroyed too is not recognised this way, nor are two equal copies used
  side by side with one key holder. A cloned dataset needs its own key holder; the runbook must say so.
- `domain_key_status` derives `Live`, `KeysDeleted`, `Destroyed` or `Unknown` from the store alone.
- `delete_domain_keys` refuses unknown domains; `init` refuses to overwrite an existing store.

### 3.2 Erase ledger (`nerofs-metadata/src/erase.rs`, prefix `L`)

All integers are big-endian. On encrypted datasets the values are `NFMV`-sealed like other rows.

`L ‖ 1 ‖ erase_id[8]` — one row per erase, kept for ever; it is the receipt. `erase_id` is the LSN of the
request record.

| Offset | Size | Field |
|---|---|---|
| 0 | 1 | `version` = 1 |
| 1 | 1 | `state`: 1 `Requested`, 2 `Cancelled`, 3 `Sealed`, 4 `KeysDeleted`, 5 `Destroyed` |
| 2 | 1 | `origin`: 1 `Request`, 2 `KeyStore` (rebuilt from tombstones, §5.5) |
| 3 | 1 | version of the residual table (ADR-0014 D9) |
| 4 | 8 | `erase_id` |
| 12 | 16 | requested domain |
| 28 | 24 | times: requested, not before, cancelled (ns since the epoch, 0 = not yet) |
| 52 | 8 | seal LSN |
| 60 | 32 | times: sealed, keys deleted, destroyed, purged |
| 92 | 16 | old and new wrapping epoch |
| 108 | 6 | lengths: domain count, holder kind, holder detail |
| 114 | n | domain ids ascending, holder kind, holder detail |

`L ‖ 2 ‖ domain_id[16]` — `version(1)=1 | reserved(3)=0 | root_inode(8)`: the directory the domain was set on.

`purged` is separate from the state: with a holder that cannot confirm, data is purged while the receipt
stays at `KeysDeleted`. The decoder rejects any job whose state lacks the fields that prove it.
`Vfs::advance_erases` holds the schedule (§5.2). `rolled` records the roll that counts: a second one replaces it only
if a key came back with an old key store and was deleted again. `confirm_destroyed`
adds a late confirmation and keeps the epochs, since other erases may have rolled further in the meantime.

### 3.3 The rest

- `DatasetCrypto::erase_domain_keys` drops subkeys for good; `is_domain_erased` tells "erased" from
  "missing". Only the first may ever be skipped at replay.
- `docs/ERASE_LEDGER.md` and `scripts/check-erase-ledger.sh`: CI fails when a key prefix, record kind or
  format magic has no row (criterion 3). **WP-2.5a, 2.5b and 2.5c each owe rows** once both are merged.
  `Q` and `S` already have a row that says "Not defined yet"; the script cannot see that they need text.
- Fuzz target `erase_record`.

## 4. Part B: format

Format flag `INCOMPAT_ERASE_DOMAINS = 1 << 5` in `F`. WP-2.4c took `1 << 3`, so WP-2.5a, which merges first, moves to
`1 << 4`; two features on one bit would let a binary open what it does not know. Set by the first `SetDomain` or
`Erase` record and never cleared: an older binary would show sealed data as damage. As for ACLs, the flag is set in
the transaction that applies the first `L` row. The records carry no `F` post-image, so none can clear a flag that a
pending record sets, and no checkpoint is needed before them.

| Kind | Name | Payload |
|---|---|---|
| `0x0160` | `SET_DOMAIN` | directory id(8), inode post-image (its domain and epoch are the new ones), `T` row(40); the `L ‖ 2` row follows from them |
| `0x0161` | `ERASE_REQUEST` | length(4) and `L ‖ 1` row; the domain's `T` row(40), now `Requested` |
| `0x0162` | `ERASE_CANCEL` | the same; the `T` row is `Active` again |
| `0x0163` | `ERASE` | `L ‖ 1` row with every domain, one `T` row for each, in the same order; flag(1); with 1, the root entry as in `RMDIR` (name sealed for the **parent** domain) |
| `0x0164` | `ERASE_PROGRESS` | `L ‖ 1` row and the `T` rows, which follow its state |
| `0x0165..=0x016F` | reserved | refused |

All are post-images with preconditions on the stored rows. A record moves its job by exactly one step (`EraseJob::is_step_after`);
`ERASE` must name the root domain and everything nested in it, nothing else. All five are refused in an unencrypted
dataset. `T` becomes `Purged` only from `Destroyed`.
The outer header carries the parent domain for `ERASE` and the zero domain otherwise. Match arms to extend:
the list in `WP-2.5c.md` §5.3.

## 5. Part B: behaviour

### 5.1 Setting a domain

`set_directory_domain(dir)`: encrypted object plane only; `dir` is an empty directory, not a domain root,
without xattrs or open handles, in an `Active` domain; at most 4 096 domains (T-O1). Create the key in the
key store **first**, then log `SET_DOMAIN`. A crash between the two leaves an unused key. It is reported, not
deleted: after a metadata restore it may belong to a domain in a newer backup. `Vfs::unused_keys` lists such keys, which
count against the limit of the key store, and `Vfs::delete_unused_key` deletes one when the administrator asks.

- New children take the domain of their parent, as now. `DataStore::create_empty` gains the domain, through
  `DataOp::Create` (F5); chunks are sealed under the newest registered key epoch of that domain. This comes first, with a test that opens the envelopes.
- Renaming a domain root is allowed when source and target directory are in the domain that holds its
  entry (F8). Everything else stays `CrossDevice`.
- `rmdir` of a domain root is refused with `NotPermitted`. Removing a directory must neither destroy a key
  (snapshots may still need it) nor leave a key that nobody can name.

### 5.2 The five steps

| Step | Does | Safe to repeat because |
|---|---|---|
| Request | Checks capability, holds and that no ancestor or descendant has an open request; logs `ERASE_REQUEST`. Default delay 24 h, 0 allowed | |
| Seal | Under one mutation lock: checks holds **again**, collects the domain and all nested ones from `T` that are not erased yet, logs `ERASE`. Then makes it durable | Applied once; replay sets the same rows |
| Delete keys | `run_checkpoint(true)` until `K` and `V` are at or above the seal LSN; then `delete_domain_keys`, `erase_domain_keys`, `ERASE_PROGRESS` | Tombstoned domains are skipped |
| Roll | Skipped if the tombstones name an epoch below the current one (an earlier roll served them). Otherwise `roll_wek`. Then `ERASE_PROGRESS` | Retired epochs are remembered |
| Purge | §5.4, then `ERASE_PROGRESS` | Deleting absent rows does nothing |

`confirmed` in the progress record means `domain_key_status` = `Destroyed` for **every** domain of the job, never
one positive receipt. At the roll, the recorded epochs are the **lowest** tombstone epoch of the job and the current one; later confirmations keep them. When a roll fails, purge
runs anyway; it needs no key holder.

**Key store backup.** A roll makes every older copy of the key store useless, on purpose. From then until the next
backup, one file holds the only way to the dataset. `roll_wek` therefore gets a hook between its commit and the
destruction, where the caller can store a copy (`HeldKeyStore::with_copies`); as long as that fails, no epoch is
destroyed. Without a hook, the receipt and the runbook state the exposure. A copy
that lists an interrupted epoch *above* its current one may have been taken inside a roll; a restore check warns.

**When the roll happens.** `VfsOptions::key_roll_window` lets erases wait for each other, up to the 24 h of `Q2-05`. The
default is **zero**: until the roll, an older copy of the key store still opens the erased keys, so waiting is
something an administrator chooses. A roll serves every erase whose keys are deleted by then. If the holder fails or does
not confirm, it is asked again after 1 minute, then after twice as long each time, up to 24 h. A restart forgets the
pause. Failed rolls and missing confirmations have pauses of their own, so that an erase that waits for the
administrator does not hold up the roll for a new one. A roll is recorded only once the holder has answered: with a
holder that cannot confirm, a failed copy or destruction is tried again like any other.

**Interrupted rolls.** After a crash inside a roll, a job stays at `KeysDeleted` and the receipt names the reason. The
administrator ends it with an explicit call, `Vfs::confirm_live_key_store(cap)`, after checking that the dataset is not
running from a copy. It is not automatic, because a copy of the whole dataset would answer the same way.

**Automatic retries** (Low findings N2 to N4 and N6 of the second security review). In the key store:

- every failed roll records one epoch. A holder that can confirm gets at most 64 (`MAX_INTERRUPTED_ROLLS`);
  then a roll is refused until the administrator's call. Retries still back off (step 7 of §8);
- a store larger than the reader accepts is refused before it is written, and new domains leave 1 MiB free, so
  that tombstones never block a deletion or a roll;
- `destroy_interrupted_weks` works at once, without a later roll. It keeps the highest number recorded, because
  a number is never used twice;
- "the holder has an epoch that this store does not know" means an old copy of the store. The way out is the
  newest copy, and the runbook must say so. A crash between creating an absent epoch again and deleting it
  leaves a key that waits for the administrator's call.

**In-flight readers.** `erase_domain_keys` drops the context's keys, but a running read can hold its own reference.
*Delete keys* therefore waits for the operations that began before the seal, and evicts plaintext caches (ADR-0014
D7), before `KeysDeleted` is returned.

The order in *Delete keys* settles F7: no record that needs the key is above the replay floor when the key
goes. ADR-0014 D7 lets recovery drop such payloads instead; that is needed only for old backups (§5.5).

`advance_erases(now)` performs the due actions and returns the next time. Who calls it periodically is a
Phase 4 matter; until then the caller does. The delay uses the wall clock: someone who can set the
server's clock forward can shorten it. That is a residual to document, since only an administrator can.

From the seal on, every operation that reaches an inode of a sealed domain returns `Stale`, open handles
and locks included. `dir_inode` and `named_inode` are **not** enough: `getattr`, `access`, `read`, `write`, `setattr`,
`readlink`, the target of `link` and the calls in `vfs/ext.rs` and `vfs/acl.rs` use `get_inode` directly. One write accepted after the
checkpoint would need the deleted key at the next carve. All client operations therefore go through a single
accessor that checks an in-memory set loaded at open, and a test calls every public operation on a sealed domain.

**Dataset erase** seals everything. It needs two more things: a `DatasetCrypto` constructor that accepts an erased
default domain (today `new_single_domain` requires its key), or the dataset could not be opened to finish the roll;
and `Vfs::purge`, which deletes the ledger with everything else, must hand the final receipt to the caller first. It refuses until the job is `Destroyed`, or rolled with a
holder that cannot confirm. For a dataset erase it replaces the *Purge* step.

### 5.3 Snapshots, holds and restore

- `snapshots_holding_domain` (WP-2.5c §9). A compliance hold refuses the request and the seal. A governance
  hold needs its own capability. A snapshot **without** a hold never blocks an erase and does not save the
  data: after the seal, no snapshot brings it back, the automatic safety snapshot included.
- The other five points of `WP-2.5c.md` §9 are implemented as written there.
- A snapshot is refused while a domain is `Sealed`. A restore is refused until every sealed domain is purged: before
  that it would put rows back that the purge has to remove. Afterwards it leaves out the entries of the erased
  directories, corrects the directories around them, and names them in `RestoreReport::erased`.
- There is no way to lift a hold yet, so every hold refuses the request and the seal, governance included.
- A restore can leave a domain without a directory (it was set after the snapshot). Its key is kept, because
  the safety snapshot may need it. It stays listed and can be erased by id.
- After such a restore the old directory is a plain directory of the *parent* domain, with live data, while
  `L ‖ 2` still names its inode. `ERASE` has the entry part **only if the live `I` row of that inode names the erased
  domain**; otherwise it would remove data that nobody asked to erase. `L` is not protected by snapshots.

### 5.4 Purge, GC and quotas

- GC needs no rule for erased domains: the purge removes their manifests, live and in `H` rows, in durable commits, and
  the data store forgets the files. After that their chunks are dead like any others. The grace period applies.
- `Vfs::purge` refuses while an erase has no final receipt (§5.2). An erase of the whole dataset is not purged row by
  row; `Vfs::purge` removes that dataset.
- The purge runs in the call of `advance_erases` that deletes the keys. It needs no key holder and does not wait for
  the roll. It can fail and be tried again without touching what the receipt says about the keys.
- Purge deletes the domain's `I`, `D`, `R`, `C`, `X`, `A`, `M`, `Z` and `U` rows in batches of 1 024, and the
  matching `H` rows in every snapshot (as many as the step limit of the snapshot cleanup allows). It **bypasses `CowTxn`**, or each deletion would be copied into the
  newest snapshot. It is not journaled: no later record can touch a sealed domain.
- The domain root needs care: the directory existed in the parent domain before `SET_DOMAIN`. In each
  snapshot epoch, delete its rows only if the `I` row visible there names the erased domain.
- Rows are found by scanning `I`. There is no index by domain; the cost at 1M files goes to WP-2.6.
- **Order**, so that an interrupted purge can find the rest: oldest snapshot epoch first, live rows last (an older
  view falls through to newer rows), and within each epoch the `I` row of an inode after all rows that depend on it.
  Purge and snapshot cleanup exclude each other, because cleanup moves `H` rows between epochs.
- A snapshot that is being deleted can hold `D`, `R`, `C`, `X`, `A` and `M` rows whose inode has no `I` row. No replay (§5.5)
  is known to leave any, but after one they are looked for too, as a precaution. That happens only after an erase that was rebuilt from the key store, or while an epoch is being
  deleted, and only right after `run_checkpoint(true)` under the mutation lock, for as long as reading all keys takes. At any other moment the `M` row of a
  file that was just reclaimed looks the same, although the data store is about to remove it itself.
- A damaged `I` row does not stop the purge: one readable row of the inode, live or in a snapshot, tells its domain. If there
  is none, everything else is removed, the purge is not recorded, and the error names the inode. A restore is then
  allowed all the same, because it may be the repair. While quotas are counted, any damaged live `I` row delays the
  record of the purge, because usage cannot be counted again; until the repair the erased bytes stay charged.
- A step is limited in the rows that it deletes and in those that it only looks at, because writers wait for it.
- Quota usage: purge must not change usage rows outside the journal, because later `Charged` records state
  absolute values. A sealed domain stays counted until the purge, which then switches accounting on once more: that
  record recounts everything. Only after it is the purge recorded. `reclaim_orphans` skips the orphans of a sealed domain.
- Repair drops results for erased domains (WP-2.5b §8). Keyless scrub keeps working on unpurged chunks.
- Name-opening scans skip domains that are sealed or later (F9).

### 5.5 Open and old backups

`DatasetCrypto` is built from the current key store: live domains registered, tombstones passed to
`erase_domain_keys`. Then, before serving:

0. **Check first, write later.** A read-only pass over the key store, the `T` rows and the journal's `SET_DOMAIN`, `ERASE`
   and `ERASE_PROGRESS` records computes the final `T` state. Checks 3 and 4 use that state and run before anything is
   written, and it decides which keys `DatasetCrypto` gets. If tombstones and metadata disagree and no sealed job
   explains it, a normal open refuses with `InvalidConfig` and names the domains. Only an open with the explicit option
   "restore of an old backup" continues. Otherwise the key store of a *copy* of the dataset, in which another domain
   was erased, would seal a live domain of the original: both have the same dataset id and the same `K_ds`.

1. **Replay.** A record of an *erased* domain (never one that is merely missing) is not skipped as a whole: records
   outside the domain build on it. `RECLAIM_ORPHAN` and `SET_DOMAIN` have the zero domain and expect the earlier
   effect, and a `CHARGED` record states absolute usage that the next live record continues. ADR-0014 D7 asks for
   its metadata effects. Those that need no `K_d` are applied, the others dropped:

   | Applied | Dropped |
   |---|---|
   | `I`, `A` and `Z` rows; usage rows as stated, without recomputing the delta; creation and removal of the file's data object | `D`, `R`, `C`, `X` rows and every precondition on them (their keys contain a hash keyed with `K_d.name`); write, truncate and punch (a cut chunk must be read first) |

   The decoder returns the sealed parts as opaque bytes. What stays behind is unreadable and removed by the purge.
   One exception: a record that removes a directory takes all its `D`, `R` and `C` rows along, by their prefix, and
   so does `SET_DOMAIN` of a directory in an erased domain. An `R` row
   without its directory would stop every later rebuild of the casefold index.
   One test per case, and one for a tree that was built and removed entirely inside the replayed range.
2. **Reconcile.** Group the tombstones whose `T` row is not at least `KeysDeleted` by erase LSN **and** time (a restored
   backup uses LSNs again). If a sealed job
   names them, continue it (a crash inside *Delete keys*). If not, the metadata is older than the erase: log `ERASE`
   with `EraseJob::recovered` for each group, then continue normally. Its receipt says that it was rebuilt and that
   the original request is unknown; the first receipt is only in newer metadata or with whoever saved it. An open
   request for one of these domains is replaced. The root of a group is the domain whose parent in `T` is outside it; a
   group with several gets one job each. There is no entry part if that parent is erased itself. A
   domain nested in the root that still has its key came from another backup. ADR-0014 D1 makes an erase recursive, so it
   joins the job and loses its key too. A tombstone **without** a `T` row belongs to a domain created after
   the backup; nothing of it is in the metadata, so it is only reported.
3. The reverse, a live key whose `T` row says `KeysDeleted` or later, means an older key store. The key is deleted
   again before anything is served, under the same explicit option, and never reaches `DatasetCrypto`. If the job
   says `Destroyed` and the key still opens, the receipt was wrong: report it as an error, do not repair it silently.
   A read-only open can log nothing, so it bars these domains, with all nested ones, and hides their directory entries, in memory.
4. A `T` row of any state with neither key nor tombstone refuses the open with `InvalidConfig`: wrong key store.
5. The data store and the `Vfs` must share one `DatasetCrypto`, and it must have every live key of the key store. Two copies,
   or an old one, would keep a sealed domain open in one place.

Only the latest key store may be used with a metadata backup. The runbook must say so, and also
that opening needs a writable key store directory with free space.

Moving a dataset to another key holder is not part of this package. The new holder would answer "absent" for every
old epoch, which reads as destroyed. Whoever adds it must store the holder with each retired epoch and keep the
domains that such an epoch can open at `KeysDeleted`. Emptying the list first is no option: the local holder never
confirms.

### 5.6 Interfaces

`nerofs-vfs` must not depend on `nerofs-security` (`ARCHITECTURE.md` §6), so the trait `DomainKeyStore` in
`nerofs-core` covers create, delete, roll, retry and status; `HeldKeyStore` in `nerofs-security` implements it over
`FlatKeyStore` and a `KeyHolder` (written).

```rust
Vfs::set_directory_domain(&self, cap: &EraseCapability, dir: InodeId) -> Result<DomainId>
Vfs::list_domains(&self) -> Result<Vec<DomainInfo>>
Vfs::request_erase(&self, cap: &EraseCapability, domain: DomainId, opts: EraseOptions) -> Result<EraseJob>
Vfs::cancel_erase(&self, cap: &EraseCapability, id: Lsn) -> Result<EraseJob>
Vfs::advance_erases(&self) -> Result<EraseProgress>
Vfs::confirm_live_key_store(&self, cap: &EraseCapability) -> Result<EraseProgress>
Vfs::erase_receipt(&self, id: Lsn) -> Result<EraseReceipt>
```

`EraseReceipt` holds the job, the holder's capability and the text of the residual table it refers to. It
names the **weakest** proven state first. Logs carry ids only (`Q2-09`).

## 6. Residuals to add to ADR-0014 D9

Proposed text for the controller; the table version becomes 2 when it is accepted.

| Location | What remains |
|---|---|
| Snapshots | Names and times of snapshots; past tree shape in `H` keys; the domain root's own name in snapshots of the parent domain |
| Erase ledger, key store tombstones | Domain ids, times, wrapping epochs, the holder's answer, the root's inode number, for ever |
| Dataset erase | Attributes stay readable under `K_ds` until the dataset is purged, and in backups for as long as a wrapping key for `K_ds` lives |
| OpenBao storage | Backups and replicas of OpenBao itself (row 10). `encrypt` on an absent key creates it when the token may `create` (seen on 2.7.4), so `wrap` looks the key up first, and the token policy grants only `update` on the encrypt path |

## 7. Acceptance criteria

Tests in `crates/nerofs-vfs/src/vfs/tests/wp25d.rs`, encrypted `ObjectData`, canary content and names.

1. The ADR-0014 tests (two are part of others: `erase_marker_scan` and `erase_survivors_verify` of `erase_key_reachability`,
   `erase_restore_old_backup` is `an_old_backup_does_not_bring_erased_data_back`): `erase_key_reachability`, `erase_marker_scan`, `erase_survivors_verify`,
   `erase_restore_old_backup`, `erase_scrub_without_key`, `xdev_across_domains`, and the D9 row tests that are
   not marked Phase 3 or 6. `erase_key_reachability` tries every reachable key on every envelope and name in
   journal, metadata, packs, all object versions and all backups. **It runs with a snapshot of the domain and
   again after a restore.** A control run without the roll must fail. (`crates/nerofs-server/tests/erase.rs`, with the real
   key store and real files. "All object versions" are the copies of the packs after every step: a remote object is a
   whole pack, so the remote tier adds no other bytes.)
2. `erase_crash_matrix` (T-C4): a crash at each of the five transitions × ≥ 200 seeds, and inside every step
   of the roll, with a journaled key store file. After recovery the job completes, survivors read back, and
   nothing is readable after `KeysDeleted` was returned (`wp25d_crash.rs`; the key store is simulated, its own file has
   crash tests in `nerofs-security`). The purge also crashes between batches, with snapshots, and so do a restore after
   it, the creation of a domain and the deletion of an unused key.
3. `prop_domain_binding`: after random operations every envelope, name, xattr and manifest opens with the
   domain of its inode and with no other (F5).
4. Holds: compliance refuses at request and at seal; governance needs its capability; no hold does not block.
5. Purge with 0, 1 and several snapshots: no row of the domain is left; every other row and every other
   snapshot is unchanged; the space comes back after grace; `verify_quotas()` is empty after seal and purge.
6. `Destroyed` is never reported with `LocalSealedKeyHolder`, with the holder offline, or with a wrong holder.
   `erase_key_holder_destroy_confirmed` runs against OpenBao, with a DELETE that fails half way
   (`scripts/openbao-lab.sh`; also in CI).
7. Every public operation returns `Stale` on a sealed domain. Erase after a restore leaves the plain directory alone.
8. A dataset erase can be finished after a restart, and its receipt outlives `Vfs::purge`.
9. Part A unit tests; `erase_record`, `key_store_record`, `vfs_record_v2_decode` at T-F1; T-B7 measured.
10. Independent G2 review with every Critical and Important finding fixed.

**Mutants to kill:** delete keys before the checkpoint; skip records of a *missing* key; purge through
`CowTxn`; no second hold check at the seal; nested domains left out; files sealed under the default domain;
forget a retired epoch on an unconfirmed answer; destroy a key after a failed commit, or before the opened store is
written again; report `Destroyed` from one receipt; delete the `I` row before its dependents; open
without writing the store again; destroy an interrupted epoch without the call;
sweep every row without an `I` row; reconcile without the first pass.

## 8. Work order

1. Part A: compile, test, G2. It can merge on its own once WP-2.4c is in.
2. F5: domain in `DataStore` (written). 3. Flag, kinds, codecs, golden bytes. 4. `SET_DOMAIN`, rename and `rmdir` rules.
5. Request, cancel, seal, access checks. 6. Key trait, key deletion, open reconciliation. 7. Roll, receipt (3 to 7 written). A key
that was deleted again after a restore has a new tombstone, whose epoch may be the current one: such a job needs a roll
of its own before `Destroyed`, whatever it recorded earlier.
8. Purge, GC, quotas, snapshots. 9. Crash matrix, reachability, mutants, OpenBao lab run. 10. Docs
(`ADR-0014` D9, `THREAT_MODEL.md`, `METADATA_ENGINE_DESIGN.md` §3, `USER_GUIDE.md`), wrap-up.

Steps 2 to 5 need WP-2.4c and WP-2.5a merged; step 8 needs WP-2.5c. G2 looks at steps 6 and 8 before going on.

## 9. Decisions and risks

ADR-0014 and `Q2-03` to `Q2-08` settle what an erase destroys. The rulings proposed here only choose the
reversible side where they are silent: `rmdir` never destroys a key; unused keys are reported, not deleted; a
failed commit never destroys a wrapping key. Nothing is open for the owner.

| Risk | Handling |
|---|---|
| A receipt that promises too much | State derived from stored proof; decoder rejects unproven states; mutants above |
| Losing a wrapping key that is still needed | One owner; durable commit before destroy; refuse after a failed commit; proof of the right holder |
| The seal recounts quotas with writes stopped | Only with accounting on; measured in WP-2.6 |
| A key holder that is down for long | The job waits in `KeysDeleted`, visible in the receipt; purge goes on without it |
| WP-2.5a to 2.5c change names or layouts | Re-check §4 and §5 at the branch point |
