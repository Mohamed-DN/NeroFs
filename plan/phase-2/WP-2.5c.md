# WP-2.5c — Metadata-level snapshots: create, list, view, delete, restore

- Step: 2.5c (`plan/phase-2/PHASE-2-PLAN.md` §2.5c)
- Branch: `wp-2.5c-snapshots`, from `main` after WP-2.5a merges
- Tags: `integrity`
- Gates: G1, G2 (independent integrity review), G3, **G4** (crash suite); G5 for the new decoders
- Depends on: 2.2b (GC, holds), 2.5a (quotas). Followed by 2.5d (erase domains), see §9
- Rules bound here: `INV-1..INV-9`, `I-01`, `I-14` (hold fields only), `Q2-03`, `TM-MC-04`,
  `TM-RW-01`, `TM-RW-03`, `TM-XT-02`, ADR-0005, ADR-0014
- Exit criterion served: **E5**, snapshot half
- Status: written, merged with WP-2.5a and WP-2.5d, and tested in a cloud container, which is not the lab gate. Open:
  the lab run, the merge with WP-2.5b, the measurements of §12.4 and the power cuts of §12.2.4. ADR-0016 is proposed. `UNVERIFIED` marks what was not checked.

## 1. Goal

A snapshot is the exact state of one dataset at one journal position. After this WP the library can:

1. create a snapshot at a cost that does not depend on the number of files;
2. list snapshots and report the space they hold;
3. read files, directories, xattrs and ACLs as they were (read-only view);
4. delete a snapshot, in any order, and get its space back through GC;
5. restore the whole dataset to a snapshot, keeping newer snapshots;
6. prove by a Merkle root that a snapshot has not changed.

**In scope:** the object plane only. A Native File Mode dataset returns `Unsupported` for every call.

**Not in scope:** CLI (Phase 4), protocol names such as `.snapshot` or Previous Versions (Phase 5),
schedules and retention, setting holds (Phase 6; only the fields exist), single-file restore by
server-side copy, clones, replication. The production server opens datasets on `NativeData` only
(`crates/nerofs-server/src/datasets.rs`), so in Phase 2 this is a library API exercised by tests.

## 2. Mechanism

### 2.1 Options

| | A. Before-image rows (**chosen**) | B. Full copy of the metadata | C. redb persistent savepoints | D. Epoch in every key |
|---|---|---|---|---|
| Create | O(1) in metadata size | O(files) | O(1) | O(1) |
| Write cost while a snapshot exists | one extra read, plus one extra row the first time a key changes | none | none visible | every key longer, every read a range scan |
| Delete in any order | yes | yes | yes, but freed pages stay until then | yes, with a scan |
| Restore keeps newer snapshots | yes | yes | **no**: later savepoints become invalid | yes |
| Works on every `MetadataEngine` | yes | yes | no, redb only | yes |
| Changes existing keys | no | no | no | **yes**, all of them |

### 2.2 Before-image rows

New key prefix `H`. The first time a protected key changes after a snapshot, its old stored bytes are
copied, unmodified, to `H ‖ snapshot_id ‖ original_key`. The live rows keep their present layout.

- **Protected prefixes:** `I`, `D`, `R`, `C`, `X`, `A`, `M`, `Z`. All of them start with
  `prefix ‖ inode_id`, where the id is the inode itself or the parent directory.
- **Not protected:** `F`, `G`, `N`, `K`, `V`, `W`, `E`, `L` (a restore must not undo an erase), `O`, `T`, `U`, `P`, `Q`, and `B` (scrub state,
  WP-2.5b). These are allocator and cursor state, keys, protocol state or current policy. For `Q` see
  §8. `switch_profile` changes the meaning of `C`, so it returns `InvalidArgument` while any snapshot
  row exists.
- Bytes are copied verbatim. On an encrypted dataset the value stays sealed under its original key as
  AAD, so preserving, moving, restoring and deleting rows needs **no domain key**.

Let `Live` and `Deleting` be the two snapshot states (§5.1).

**Writer rule.** Before a put or delete of protected key `k`, with `t` = the newest `Live` snapshot:
do nothing if there is no `t`, or if `ino(k) ≥ t.alloc_next` (the inode did not exist). Otherwise, if
no `H` row for `k` exists in any epoch `≥ t`, **including epochs in state `Deleting`**, write
`H ‖ t ‖ k` = the current stored value, or the "absent" marker.

**View rule.** The value of `k` in snapshot `s`: absent if `ino(k) ≥ s.alloc_next`; otherwise the row
of the smallest epoch `e ≥ s` that has one, `Deleting` epochs included; otherwise the live value.

**Delete rule.** Mark `s` as `Deleting`. For each row `(s, k)`, let `t` be the newest snapshot older
than `s`. If `t` exists, `ino(k) < t.alloc_next`, and `t` has no row for `k`, move the row to `t`.
Otherwise drop it. Remove the `S` row in the transaction that leaves `H ‖ s` empty.
The predecessor `t` may itself be `Deleting`; the rule is the same.

This is the idea of the ZFS deadlist (delete hands blocks to the neighbour snapshot,
[Ahrens, BSDCan 2019](https://papers.freebsd.org/2019/BSDCan/ahrens-How_ZFS_Snapshots_Really_Work.files/ahrens-How_ZFS_Snapshots_Really_Work.pdf)),
applied to keys instead of blocks.

**Design check done for this brief.** A throwaway Python model of these rules, not in the repository,
ran 3 000 random sequences of 60 steps (21 666 creates, 12 665 deletes, 6 412 restores, 445 746 view
comparisons) without a violation. Three mutants were each detected: ignoring `Deleting` epochs in the
writer rule, no `alloc_next` rule in the view, and dropping rows instead of moving them. The model
covers neither crashes nor encryption nor real code; §12 repeats the property on the implementation.

### 2.3 One choke point

A missed copy silently corrupts a snapshot, so the rule must not depend on each call site. Add
`CowTxn<'a, W: WriteTxn>` in new `nerofs-metadata/src/cow.rs`: it implements `WriteTxn`, intercepts `put` and `delete`,
applies the writer rule and forwards. It must wrap **every** write transaction that touches a
protected prefix:

- `apply_batch` and `apply_engine` (`vfs/apply.rs`), and the recovery path that calls the latter;
- `apply_delete_all_xattrs`, `apply_rebuild_casefold_index`, every range delete;
- `write_checkpoint_with_carve`, the only writer of `M` rows;
- the restore batches of §7.

`CowTxn` reads `S` rows once per transaction. The list of snapshots changes only through journal
records and the cleanup step, both on the applier path. With no `Live` snapshot it adds no read per
key. A unit test greps the crate for `begin_write`-style calls outside an allow-list, as a guard
against new unwrapped writers.

`MAX_KEY` (4 096) leaves room for the 9 added bytes. A protected value may have at most
`MAX_VALUE − 1` bytes, which is 16 MiB: check it at the original `put`, so that preserving cannot fail later.

A manifest above 1 MiB (16 MiB before WP-2.2c) is stored in several rows. A checkpoint and a restore write all of them, changed or
not, so the rows that a snapshot preserved of a manifest are the whole manifest
(`nerofs-metadata/src/manifest.rs`). The exception: while a newer snapshot in state `Deleting` still holds the
manifest, an older one may have markers for pieces added since and nothing else. A cleanup moves the manifest rows of one file in one step or not at
all.

## 3. Snapshot id, create and the journal

**The id is the LSN of the create record.** It is unique and increasing without a counter, and it
names the exact point in time. `0` is never used and means "none".

`Vfs::create_snapshot(name)`:

1. `begin()` (mutation lock). Validate the name: 1 to 255 bytes, UTF-8, no control character, not used
   by another `Live` snapshot (`AlreadyExists`). Check the limit T-O9 (§11) and that no restore is
   pending.
2. `sync()` and `run_checkpoint(true)`. Now every earlier record is applied, carved and in `M` rows.
   Choose `created`: the wall clock, moved forward to the next whole second that no `Live` snapshot
   uses if its second is taken. SMB Previous Versions names a snapshot by time alone, with one-second
   resolution
   ([MS-SMB2 3.3.5.9.4](https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-smb2/da357ac3-fb52-4cb7-a389-6970b223cd74)),
   so two snapshots in one second could not be told apart later. The time is not forced to increase: one
   wrong clock reading in the future would otherwise shift every later snapshot. Order is given by the id.
3. Log `SnapshotCreate` with `snapshot_id` = the LSN it will receive. All journal appends happen under
   the mutation lock, `drain_remote` included, so the prediction holds; a mismatch is `Corrupt`.
4. `make_durable()`, then `run_checkpoint(true)`. Only then return the id.

**Preconditions at apply and at replay:** `snapshot_id == lsn`; `applied == K == V == lsn − 1`;
`alloc_next` not above the durable id limit in `N`; name and `created` second unique and count below the
limit among `Live` snapshots.

The cursor condition carries the design. A create is always the first record after a checkpoint, so a
crash replays it against exactly the state it was logged against. Without it, recovery could apply
the record before the carve of earlier writes, and the snapshot would keep old manifests.

The price: metadata that was lost, or put back from an older copy, cannot be rebuilt from a journal that
holds a later create or restore. Open refuses that with `Corrupt` and changes nothing; metadata, journal
and data have to come from one backup (`docs/OPERATIONS.md` §7). Rebuilding would give a snapshot that may
lack content without anybody noticing.

**Preconditions may look only at journaled state.** Cleanup progress (§4) is not journaled and a crash
may lose it. A limit that counted `Deleting` rows could pass at log time and fail at replay, turning
the dataset read-only. Count `Live` rows only.

**Format flag.** Applying a create sets `RO_COMPAT_SNAPSHOTS = 1 << 0` in the `F` row, in the same
transaction, as storing an ACL sets `INCOMPAT_ACL`. A post-image of `F` in the record could undo a flag
that another record set in between. The flag is never cleared. An older binary
then opens the dataset read-only; it must not write, because it would skip the copies.

Creating stalls mutations for one flush and carve. WP-2.6 measures it (§12.4).

## 4. Delete

`Vfs::delete_snapshot(id)` logs `SnapshotDelete` (post-image of the `S` row with state `Deleting`) and
returns once it is durable. It refuses when `hold_mode ≠ 0`, or while the snapshot is being restored.
From that moment the snapshot is not listed as usable and open views of it return `Stale`.

Cleanup applies the delete rule in steps of at most 1 024 rows, one engine transaction each, on the
applier thread between batches. It is not journaled: every step is idempotent and any prefix of them
is a valid state, so a lost lazy commit only repeats work. It resumes after open. `run_gc` always
drives it to completion first and makes the result durable.

Snapshots are never deleted automatically, not even on a full device. Deleting must work on a full
device: `SnapshotDelete` carries no data and skips the space admission of WP-2.5a §3.5. If the journal
cannot append, delete returns `ReadOnly`, as every mutation does then, and nothing is half deleted.

**Full local tier.** WP-2.5a refuses a write that does not fit before it is acknowledged, and replay may
exceed the configured limit, so a full dataset opens and its snapshots can be deleted
(`deleting_a_snapshot_frees_a_full_tier`). A create needs room; a delete is refused only when others have used up the reserve too (since 2026-12-24; before, its checkpoint could then stop the dataset).

**Full metadata device.** While a snapshot is live, the first change of an old row also copies it, so
even `unlink` and `chmod` take room, and WP-2.5a never refuses those. Such a change can now return
`NoSpace`: admission counts the bytes that `SnapshotSet::copy_bytes` finds for its rows. A change that
copies nothing keeps the rule of WP-2.5a. The way out is to delete a snapshot, the oldest first.

- Cleanup and restore use small durable steps when less than 1 GiB is free, because redb reuses replaced
  pages only after a durable commit.
- Cleanup writes the copy for the older snapshot before the space of the original is free. A row that is
  too large for that stays, and with it the deleted snapshot in state `Deleting`: the older snapshot
  reads through it, it takes no more space than after the move, and GC keeps its chunks. The next GC pass,
  open or change of the snapshots tries again; without an older snapshot the row is simply dropped.
- A restore that may not fit is refused before it starts. Without a safety snapshot, rows that no snapshot
  needs are not counted, so going back to a state with fewer files works on a full device.
- An erase (WP-2.5d) that copies rows is never refused: they are few and use the reserve. The same
  holds for an erase repeated at open after a backup was restored; that path has no check of the room.
- An unlinked file whose rows cannot be copied stays as an orphan until a later open. Recovery takes a
  checkpoint whenever the orphans it removed may have used up the room it measured.

Tests: `tests/wp25c_space.rs`.

## 5. Frozen wire layouts (all integers big-endian)

On encrypted datasets every `S` value is NFMV-sealed like other metadata values. `H` values are never
sealed again.

### 5.1 Metadata rows

`S ‖ snapshot_id[8]` — snapshot record, 120 bytes plus the name:

| Offset | Size | Field |
|---|---|---|
| 0 | 1 | `version` = 1 |
| 1 | 1 | `state`: 1 `Live`, 2 `Deleting` |
| 2 | 2 | `flags`: bit 0 sealed (root valid) |
| 4 | 8 | `snapshot_id`, equal to the key |
| 12 | 8 | `alloc_next`: the first inode id not yet allocated |
| 20 | 12 | `created`: seconds (i64) and nanoseconds (u32), wall clock, immutable, unique per whole second among `Live` snapshots (§3) |
| 32 | 1 | `hold_mode`: 0 none, 1 governance, 2 compliance |
| 33 | 1 | `root_alg`: 0 none, 1 = the BLAKE3 tree of §5.4 |
| 34 | 1 | `origin`: 1 by hand, 2 schedule, 3 alarm, 4 backup, 5 automatic copy before a restore |
| 35 | 1 | reserved = 0 |
| 36 | 12 | `hold_until`: as `created`, zero when `hold_mode` = 0 |
| 48 | 1 | `profile` at creation |
| 49 | 5 | reserved = 0 |
| 54 | 32 | `root`, zero until sealed |
| 86 | 8 | `inode_count`, zero until sealed |
| 94 | 8 | `row_count`, zero until sealed |
| 102 | 4 | `domain_count`, zero until sealed |
| 106 | 12 | `keep_until`: as `created`, zero for none |
| 118 | 2 | `name_len` (1..=255) |
| 120 | n | `name` |

`origin` and `keep_until` are there so that schedules, alarms and backups (roadmap review of December 2026,
§4) need no format change. `keep_until` says when whoever took the snapshot no longer needs it. It is no
hold: it protects nothing, and nothing in this WP deletes a snapshot because of it.

`S` alone (1 byte) — dataset-wide snapshot state, 16 bytes:
`version(1)=1 | reserved(3)=0 | restore_epoch(4) | restoring_id(8)`; `restoring_id` 0 = none. An
absent row equals epoch 0 and no restore.

`S ‖ snapshot_id[8] ‖ domain_id[16]` — subtree root per erase domain, 44 bytes:
`version(1)=1 | reserved(3)=0 | inode_count(8) | subroot(32)`.

`H ‖ snapshot_id[8] ‖ original_key` — `tag(1)`, 0 absent or 1 present, then the original stored bytes
(empty for tag 0).

`parse_snapshot_key` accepts exactly 9 bytes today; add separate parsers for the two other lengths.
Decoders reject unknown versions, states, flags, origins and modes, non-zero reserved bytes, a wrong length, an
`original_key` outside the protected prefixes, and a name that breaks §3.

### 5.2 Journal kinds (range `0x0150..=0x015F`)

| Kind | Name | Payload |
|---|---|---|
| `0x0150` | `SNAPSHOT_CREATE` | `S` record |
| `0x0151` | `SNAPSHOT_DELETE` | `S` record post-image, state `Deleting` |
| `0x0152` | `SNAPSHOT_RESTORE` | `snapshot_id(8) ‖ new_restore_epoch(4)` |
| `0x0153` | `SNAPSHOT_SEAL` | `S` record post-image with the root; `count(4)`; `count` × (`domain_id(16)`, `inode_count(8)`, `subroot(32)`) |
| `0x0154` | reserved for hold changes (Phase 6) | decoders refuse it, as they do `0x0156..=0x015F` |
| `0x0155` | `SNAPSHOT_KEEP` | `S` record post-image of a snapshot of the schedule; only `keep_until` differs (`WP-3-SNAPSHOTS`, step 6) |

Post-images follow the rule of the existing records: replay sets values and never increments. Their
preconditions compare every immutable field with the stored row.

### 5.3 In-memory format constants

`KIND_WP25C_START` is used by the unknown-reserved-kind test; move that test to `0x0154`. Match arms to
extend: `data_ops`, `engine_effects`, `record_domain_and_epoch`, `validate`, `decode`, the recovery
scan, `charged`, and the usage precondition of WP-2.5a. Records wrapped in `Charged` (`0x0142`) must be
examined through `Record::inner()`.

### 5.4 Merkle root (I-01)

The root covers **stored bytes**. Sealed rows are preserved verbatim, so the root is stable, needs no
domain key to verify, and right after a restore the live state produces the same root.

- `leaf = BLAKE3("nerofs snap inode v1" ‖ inode_id(8) ‖ rows)`, where `rows` are the visible rows of that
  inode, by prefix in the order `I`, `D`, `R`, `C`, `X`, `A`, `M`, `Z` and ascending by key inside a prefix,
  each as `key_len(4) ‖ key ‖ value_len(4) ‖ value`.
- `subroot = BLAKE3("nerofs snap domain v1" ‖ domain_id(16) ‖ (inode_id(8) ‖ leaf(32))* ‖ inode_count(8))`,
  inodes ascending. The domain is the one in the inode row.
- `root = BLAKE3("nerofs snap root v1" ‖ snapshot_id(8) ‖ alloc_next(8) ‖ profile(1) ‖ inode_count(8) ‖
  row_count(8) ‖ domain_count(4) ‖ (domain_id(16) ‖ subroot(32))*)`, domains ascending.
- A row whose inode has no `I` row in the view is `Corrupt`.

Manifests contain chunk addresses, so the root commits to file content once each chunk is checked
against its address. `verify_snapshot(id, deep)` recomputes the root; `deep` also reads every chunk.
`nerofs-core` has only the one-shot `unkeyed_tag`; add a small streaming wrapper there and keep the
BLAKE3 dependency in that crate.

The root is computed in the background from a view and journaled by `seal_snapshot(id)`. An unsealed
snapshot is fully usable; `list` shows it as not verified. The root detects damage. It does **not**
prove authenticity against someone who can rewrite the metadata engine: that needs a signature or an
external anchor (later phase). State this in the documentation.

## 6. Read-only view

`Vfs::snapshot_view(id)` returns `SnapshotView`, with `getattr`, `lookup`, `readdir`, `readlink`,
`read`, `getxattr`, `listxattr`, `getacl` and `access`. No method can change anything.

- `SnapRead<R: ReadTxn>` implements `ReadTxn` with the view rule, including ordered `range`: a merge of
  the live range with the `H` ranges of every epoch `≥ s`. The existing `get_inode`, `get_dirent`,
  `resolve_dirent` and `get_casefold_entry` take any `ReadTxn` and work unchanged. They receive the
  original key, hence the right AAD.
- It runs on **one engine read transaction without the overlay**. Unapplied records are newer than
  every snapshot, so the overlay must not be consulted.
- `read` decodes the `M` row of the view and calls a new
  `DataStore::read_manifest(inode, &manifest_bytes, off, len)`, based on `read_manifest_slice`. The default
  returns `Unsupported`. The in-memory `State.committed` map holds live manifests only: never use it.
- Every call re-checks that the `S` row is `Live`, else `Stale`. A chunk missing because the snapshot
  was deleted during the read is `Stale`; a chunk missing while it is `Live` is `Corrupt`.
- Files with link count 0 (open-unlinked at that time) return `Stale`: no name leads to them.
- **Permissions are those of the snapshot**: owner, mode and ACL are evaluated as stored then. NetApp
  behaves the same way
  ([community thread](https://community.netapp.com/t5/ONTAP-Discussions/Permissions-on-snapshots-previous-versions/td-p/34773)).
  Consequence: a file made private later is still readable, through a snapshot, by whoever could read
  it then. Until Phase 5 decides how users reach snapshots, the view is an administrative library call.
  Provisional choice O-2, §13.

## 7. Restore

Restore is an **offline, dataset-wide** operation: `Vfs::restore_snapshot(self, id, opts)` consumes the
`Vfs`, as `purge` does, and the caller opens the dataset again. A refusal before anything is logged hands
the `Vfs` back in `RestoreError::dataset`, with its handles and locks intact. This settles the plan's risk on handles
and locks: none can survive. The caller unpublishes the export first. NFSv3 is stateless, so a client
that keeps the mount may re-send uncommitted writes after the reopen; document that in the runbook.

`RestoreOptions`: `force_open_handles` (default `false`: refuse with `Unavailable` while the state
manager has open handles; today it counts opens per inode, so add a total), `safety_snapshot`
(default `true`), `deep_verify` (default `false`), `allow_damaged` (default `false`).

**Procedure**

1. Preflight, changing nothing: the snapshot is `Live`; every `H` row of epochs `≥ s` has a usable key
   and value; every row of the view decodes; every chunk of
   every visible manifest is present in the local tier or the remote index; with `deep_verify`, also
   the root and every chunk. A restore that would find damage halfway must fail here. A chunk that is
   only remote needs the index entry, not a download. Rows that do not decode always refuse the
   restore. Missing chunks, including those of slice extents
   (WP-2.5b §5.3) whose address does not resolve, refuse it with the list of affected
   files, unless `allow_damaged` is set: one bad file must not make the whole snapshot useless, and
   those ranges then fail on read as they do in the live dataset.
2. With `safety_snapshot`, create a snapshot named `pre-restore-<lsn>` with origin 5. It is the undo.
   If the limit T-O9 is reached, refuse and say so; never delete another snapshot to make room.
3. `sync()`, `run_checkpoint(true)`, log `SnapshotRestore`, `make_durable()`. This is the last record
   until the restore ends. Its effect sets `restoring_id`.
4. In transactions of at most 1 024 rows, all through `CowTxn`:
   a. delete the live protected rows with `inode_id ≥ s.alloc_next`;
   b. for every key `k` with an `H` row in any epoch `≥ s`, set the live value to the view of `s`. Visit
   the epochs **from the newest to the oldest**: a cleanup step of §4 between two batches moves rows to
   older epochs, and in the opposite order a moved row lands behind the cursor and is never restored.
   Store the new cursor only after its batch is committed.
   Going through `CowTxn` is what keeps newer snapshots correct: they receive before-images of the
   state being replaced.
5. Rebuild quota usage when accounting is on (§8).
6. One `Commit::Checkpoint`: clear `restoring_id`, store the new `restore_epoch`, set `K` = `V` =
   applied = the LSN of the record. `W` keeps its value.

Each step sets a key to a function of the snapshot. Rows of `H` in epochs `≥ s` are only added, and an
added row holds the live value at that moment. Therefore **`view_s(k)` must not change while step 4
runs**: when no newer snapshot than `s` exists, `t = s` in the writer rule, and a key without a row
gets one with its present value, which is what the view already returned. The model checked restores
interrupted between arbitrary steps.

**Crash.** If the engine says `restoring_id ≠ 0`, `Vfs::open` finishes steps 4 to 6 **before it loads the
manifests**: the rows of one manifest may belong to two states until then. After the replay it looks
again, because only the journal may have had the restore; then it finishes that one and loads the
manifests a second time. A read-only open with a restore pending returns `Unavailable`: the state is mixed.

**What is not rolled back:** the id allocator `N` (ids are never reused, `ARCHITECTURE.md` §4.3), the
boot counter, format flags, quota limits, keys and domain states, remote pack rows, the snapshots
themselves. Restored `Z` rows are reclaimed by the normal orphan path at reopen.

Unlike `zfs rollback`, which discards later data and with `-r` destroys more recent snapshots
([zfs-rollback(8)](https://openzfs.github.io/openzfs-docs/man/v2.0/8/zfs-rollback.8.html)), nothing is
lost except what the user declined to keep by turning the safety snapshot off.

### 7.1 Client caches after a restore

A rollback also rolls back each inode's stored `change` value. Later writes would then reuse values
that a client already holds with other content, and it would trust a stale cache. This is a known
problem for the NFS change attribute after a crash or snapshot rollback
([LKML discussion](https://lkml.iu.edu/2210.2/03232.html)).

Fix without touching every inode: the reported attribute becomes
`(restore_epoch << 48) | stored_change`, computed where `Attr` is built. Preconditions and the cookie
allocator keep using the stored value. `restore_epoch` is also mixed into `dir_verifier`, because
directory cookies derive from the parent's `change` and would be issued again for other names; old
cookies then fail with `BadCookie` and the client restarts the listing. With epoch 0 both values must
be **bit-identical to today**.

Limits: 65 535 restores per dataset, then `InvalidArgument`; a stored `change` of 2^48 or more is
refused at the mutation rather than carried into the epoch bits.

## 8. Garbage collection, space report, quotas

**GC mark set.** Under the lock order already in `vfs/gc.rs`, after the forced checkpoint:

`mark = chunks of live manifests ∪ chunks of every manifest with an H‖*‖M‖* row ∪ existing holds`

- Since WP-2.2c writers go on after the mark. A chunk that was dead then can come back and be left to a snapshot
  before the deletion: `GcHolds::keep_new_chunks` holds what is written while a collection runs.
- `for_each_preserved` walks the `H` rows themselves, not the `S` records. `H` rows count in **every** state, `Deleting` too, until the row itself is gone.
- The metadata engine is the source of truth, read at every pass. Do not use the in-memory
  `GcHolds::add_snapshot` registry: it is empty after a restart and one missed refill deletes data.
  Remove `add_snapshot` and `remove_snapshot`.
- A manifest row that does not decode aborts the pass with `Corrupt`; never skip it.
- Cleanup commits are lazy. If any ran since the last durable commit, make a `Commit::Checkpoint`
  before the first deletion. Otherwise a power cut could bring back an `H` row whose chunks are gone.
- **Fail-open to fix:** `GcHolds::snapshot_held_chunks` and `snapshot_pinned_packs` return empty sets
  when their mutex is poisoned, and the pin calls do nothing. Fixed on this branch: the registry is
  used as it is after a poisoning. Every critical section is one map operation, so the holds of other
  threads are intact, and GC keeps protecting them. WP-2.5b repair depends on this fix.
- The grace period T-O6 still applies, so space comes back at the first pass after delete, cleanup and
  grace. Compaction moves packs, not chunk addresses, so preserved manifests stay valid.
- WP-2.5b adds one function that enumerates every manifest source, used by scrub and repair. This WP
  extends it with the `H` rows, and GC uses the same function.
- A preserved manifest may contain the slice extent of WP-2.5b (`NFMF` kind 2, `ExtentKind::Slice`: part
  of a chunk that could not be read during an edit). Collect addresses with `Extent::chunk_ref()`, never
  by matching `ExtentKind::Chunk` alone, or GC sweeps chunks a slice still needs. Repair rewrites the extent in the live
  manifest; it must **not** rewrite an `H` row, which would change the snapshot root. It need not:
  reads try the address first, so a repaired chunk serves the snapshot too.
- `purge` deletes `S` and `H` with the other rows and refuses while any snapshot has a hold.

**Space report.** The owner chose that quotas count logical size, that space held by snapshots counts
toward no limit, and that it is shown separately. `snapshot_space()` returns:

- `held_bytes`: physical bytes of chunks reachable from some snapshot and from no live manifest;
- per snapshot, `unique_bytes`: what deleting only that snapshot would free;
- `metadata_rows` and `metadata_bytes` under `H`.

A manifest in row `(e, ino)` is visible in the `Live` snapshots after the previous row of that inode, up
to `e`. Count each chunk address once. A chunk belongs to `unique_bytes` when all manifests that
mention it are visible in exactly one snapshot. The scan is on demand and O(preserved manifests); it
is not kept as a counter. It names chunks by dataset, and on encrypted datasets follows ADR-0014 D9
row 12 (administrative numbers only, no per-file breakdown).

**Quota usage.** `Q` rows are **not** protected. When accounting is on, restore always runs the
`RebuildQuota(true)` effect of WP-2.5a; when off, it leaves no usage row. This is simpler than
preserving usage rows and independent of whether accounting was on when the snapshot was taken, and
it avoids a copy on the hottest rows. It costs one scan inside an offline operation. Limits and
`INCOMPAT_QUOTA` stay as they are now. A subject left over its limit cannot grow; nothing else fails.
`SnapshotRestore` needs its own arm in the usage precondition check. `verify_quotas()` must be empty
after every restore and every recovery.

## 9. Encryption and the contract for WP-2.5d (erase domains)

A snapshot holds sealed rows and references to sealed chunks, never keys. Restore uses the **current**
key store. An erased domain is therefore unreadable in every snapshot as soon as its key is destroyed,
which is what ADR-0014 requires. WP-2.5d has to add:

1. `SnapshotView` hides inodes, and the entry of the domain root, for domains in state `Sealed` or later.
2. GC ignores manifests of domains in state `KeysDeleted` or later, so their chunks can be reclaimed
   although a snapshot still lists them.
3. The `Purged` step deletes that domain's `H` rows in all snapshots. The domain's rows are found
   through its inode ids; the subroots of the other domains stay verifiable (§5.4).
4. Restore skips erased domains and corrects the entry, link count and size of the parent for a missing
   domain root. The result differs from the snapshot root; report it, do not hide it.
5. `snapshots_holding_domain(domain_id)` returns snapshots with a hold. Q2-03: a compliance hold blocks
   erase; a governance hold only yields to the separate role. A snapshot **without** a hold never blocks
   an erase.
6. ADR-0014 D9 rows for what stays: snapshot names and times, `H` keys (tree shape in the past), and
   the domain root's own name in snapshots of the parent domain.

**State.** Point 1 is implemented here, because a view must not show what is sealed; every call of a
view and every read of `verify_snapshot` holds the lock that a seal waits for. WP-2.5d adds the rest with
the purge: once the rows are gone, GC sees the chunks as dead (point 2); a snapshot can be taken again as
soon as the keys are deleted, and restored as soon as the purge is done; `verify_snapshot` leaves out what
was erased and uses the stored root of each erased domain. No configuration key offers snapshots or erase
domains yet.

**Hold fields (I-14).** This WP writes only `hold_mode` = 0. Every reader honours other values already:
delete and purge refuse any hold. An unknown mode is a decode error, so it fails closed. Phase 6 adds
the setter, the "locks only get longer" rule and the clock rule. `created` and `hold_until` use the
wall clock; this WP deletes and restores nothing because of them.

**Threats.** TM-RW-01 is mitigated only against file-level damage: whoever holds the administrative
API can delete snapshots without a hold (TM-RW-03, Phase 4 role and Phase 6 locks). Update
`THREAT_MODEL.md` with that residual, plus a new row for old permissions being served by the view (§6).

## 10. Interfaces and files

```rust
// nerofs-vfs::vfs::snapshot: administrative calls, no Principal (as switch_profile)
Vfs::create_snapshot(&self, name: &str) -> Result<SnapshotInfo>
Vfs::create_snapshot_for(&self, name: &str, origin: SnapshotOrigin, keep_until: Option<Timestamp>) -> Result<SnapshotInfo>
Vfs::list_snapshots(&self) -> Result<Vec<SnapshotInfo>>          // ascending id; Deleting ones flagged
Vfs::delete_snapshot(&self, id: SnapshotId) -> Result<()>
Vfs::seal_snapshot(&self, id: SnapshotId) -> Result<SnapshotInfo>
Vfs::verify_snapshot(&self, id: SnapshotId, deep: bool) -> Result<SnapshotVerifyReport>
Vfs::snapshot_view(&self, id: SnapshotId) -> Result<SnapshotView<'_, E, D, S>>   // methods take &Principal
Vfs::snapshot_space(&self) -> Result<SnapshotSpaceReport>
Vfs::restore_snapshot(self, id: SnapshotId, opts: RestoreOptions) -> Result<RestoreReport, RestoreError<E, D, S>>
// nerofs-vfs::data
DataStore::manifest_chunk_addresses(&self, id: InodeId, manifest: &[u8]) -> Result<BTreeSet<ChunkAddress>>
DataStore::read_manifest(&self, id: InodeId, manifest: &[u8], off: u64, len: usize) -> Result<Vec<u8>>
```

Errors reuse existing kinds: `NotFound` (no such id), `AlreadyExists` (name), `Unsupported` (Native File
Mode), `NotPermitted` (hold), `Stale` (view of a deleted snapshot), `Unavailable` (open handles, restore
pending), `InvalidArgument` (limits), `Corrupt`. No new `ErrorKind`, so no protocol mapping changes.

| File | Change |
|---|---|
| `nerofs-metadata/src/snapshot.rs` (new) | `S`, `H` keys and values, encode, decode |
| `nerofs-metadata/src/cow.rs` (new) | `CowTxn`, `SnapRead`, cleanup and restore steps, generic over the engine |
| `nerofs-metadata/src/snapshot_root.rs` (new) | Merkle root of §5.4 |
| `nerofs-metadata/src/schema.rs`, `schema_crypto.rs` | prefix `H`, `RO_COMPAT_SNAPSHOTS`, parsers |
| `nerofs-core` | streaming BLAKE3 wrapper |
| `nerofs-vfs/src/vfs/snapshot.rs` (new) | public calls, view, sealing, space report |
| `nerofs-vfs/src/vfs/restore.rs` (new) | preflight, batches, resume at open |
| `nerofs-vfs/src/record.rs`, `vfs/{apply,overlay,recovery,ops,gc,profile}.rs` | kinds, wrapping, resume, `change` and verifier, mark set, refusals |
| `nerofs-vfs/src/{data,data_object}.rs`, `nerofs-storage/src/object/gc.rs` | `read_manifest`, hold registry survives a poisoned lock |
| `fuzz/fuzz_targets/snapshot_record.rs` (new) | decoders of §5 |
| `docs/` | `METADATA_ENGINE_DESIGN.md` §3, `STORAGE_ENGINE_DESIGN.md` §7, `THREAT_MODEL.md`, ADR-0014 D9 |

The implementer does not edit `DECISIONS.md`, `LEDGER.md`, `CHANGELOG.md`, `PROJECT_STATUS.md` or the
README (`PHASE-2-PLAN.md` §6 rule 3).

## 11. Work order

1. ADR-0016 "metadata snapshots": §2, §3, §5 and §7.1. Accepted before any format code.
2. Row and record codecs, key parsers, fuzz target.
3. `CowTxn` wrapped around every writer, with no snapshot ever created: the existing suite must pass
   unchanged. Then the writer rule.
4. Create and list, `RO_COMPAT_SNAPSHOTS`, and `SnapRead` with the view property test.
5. Delete and cleanup; GC mark set and the fail-closed holds.
6. Restore, resume at open, `restore_epoch` in `change` and the cookie verifier, quota rebuild.
7. Seal, verify, space report.
8. Crash suites, mutants, encrypted runs, documentation, E5 report.

Steps 2 to 7 are separate commits, each green on its own. Steps 3 and 5 are where a mistake loses data:
ask for the G2 review of those two before continuing.

New threshold proposed for `PHASE-2-PLAN.md` §3: **T-O9, at most 256 `Live` snapshots per dataset**
*(tune)*. A view lookup probes every newer epoch, so the limit bounds its cost, and it is what the
tests cover. Raising it later changes no format.

## 12. Acceptance criteria

### 12.1 Correctness

1. **View equals the model.** T-P1 with create, delete, cleanup steps, restore and reopen in the
   operation set; after each step every `Live` snapshot equals the model state saved at its creation
   (names, attributes, content, xattrs, ACLs, symlinks, holes). Plain and encrypted, `MemEngine` and
   redb.
2. **Completeness of the copies.** The same run asserts that `S` and `H` are empty after deleting all
   snapshots and finishing cleanup.
3. **GC.** `gc_never_deletes_referenced` (T-P5) extended with snapshots: every chunk of every `Live`
   view reads back after GC, compaction and drain; after deletion and grace the chunks are reclaimed.
   A poisoned hold registry keeps every hold.
   The remote drain covers the same chunks: one that only a snapshot holds is uploaded, and while it has
   no verified copy, or a preserved row cannot be read, cursor `W` does not move (`vfs/tests/damage.rs`).
4. **Restore.** Live state equals the model at the snapshot; the live root equals the sealed root; newer
   snapshots, the safety snapshot included, are unchanged; no inode id is issued twice; undo through the
   safety snapshot gives back the state before the restore.
5. **Caches.** For one inode, equal reported `change` never comes with different content across any
   sequence of writes and restores; an old directory cookie fails with `BadCookie` after a restore;
   without restores, `change` and the verifier are bit-identical to `main`.
6. **Quotas.** `verify_quotas()` empty after every restore and recovery, for accounting on and off at
   creation × on and off at restore. Creating a snapshot changes no usage value.
7. **Space report.** `unique_bytes` equals the bytes GC really frees when only that snapshot is deleted
   (grace 0, uncompacted packs, counted per chunk); `held_bytes` equals a brute-force recount.
8. **Refusals.** Native File Mode, holds (rows written by the test), duplicate name, 257th snapshot,
   profile switch, open handles, pending restore on read-only open, older `known_ro_compat`.
9. **Encryption.** `erase_marker_scan`-style search of the raw engine: no plaintext of names, xattrs or
   targets under `S` or `H`. Delete, cleanup, restore and shallow verify succeed without domain keys.

### 12.2 Crash (G4)

1. T-C1 and T-C2 with all four kinds in flight, on `ObjectData` (`SimData` has no
   manifests and refuses snapshots), including crashes in cleanup, between restore batches, before and
   after the final commit, and during the resume itself. Counts, seeds and commit go to `plan/phase-2/reports/e5-snapshot-quota.md`.
2. After recovery a create or delete is either fully present or absent; a restore is finished or was
   never logged; criteria 12.1.1, 12.1.3 and 12.1.6 hold.
3. Lost lazy commits are part of the schedule: cleanup progress may vanish, and a create at the limit
   must still replay.
4. T-C3 power cuts at phase exit.

### 12.3 Mutants the suite must kill

Ignore `Deleting` epochs in the writer rule; skip the `alloc_next` test in the view; drop instead of
move in cleanup; an unwrapped `write_checkpoint_with_carve`; remove the `K == V == lsn − 1` condition;
omit `H` manifests from the mark set; no durable commit before the sweep; no manifest reload after a
resumed restore; `restore_epoch` missing from `change`; overlay consulted by the view.

### 12.4 Fuzz and measurements

- `snapshot_record` and the extended `vfs_record_v2_decode` at T-F1.
- Reported to WP-2.6, no pass threshold here: create latency with a full checkpoint interval pending;
  T-B1 and T-B3 with 0, 1 and 256 snapshots; view lookup at depth 1 and 256; cleanup rate; restore time
  at 1M files; size of `H` per changed inode. Note that rewriting one block of a large file preserves
  its **whole** manifest once per snapshot (81 bytes per chunk extent).

## 13. Risks and open points

| Risk | Handling |
|---|---|
| A new code path writes protected rows without `CowTxn` | One wrapper, the guard test of §2.3, mutant in §12.3, G2 focus |
| Create stalls writers while the overlay is flushed | Bounded by `max_pending_bytes`; measured; a two-phase create would weaken §3 |
| Large manifests are copied once per file and snapshot, in all their pieces | To be measured in WP-2.6; a manifest that changes in part is a separate format change |
| The metadata device fills up | Changes that copy a row and restores that may not fit return `NoSpace`, see §4. Near full, a client can therefore fail to delete a file while a snapshot exists; the user guide must say so when a protocol or the server offers snapshots. Other programs filling the same device can still stop the dataset, as in WP-2.5a |
| Looking for copies costs one engine read per changed row while a snapshot is live | Not measured; add it to WP-2.6 |
| A damaged chunk that only a snapshot holds keeps remote durability on hold | Intended: `W` promises everything up to its LSN. Repairing the chunk or deleting the snapshot releases it |
| `nerofs-server verify-copy` reads the live files only | Done with `Vfs::verify_snapshots`: it checks each snapshot and reads each preserved version of a file once |
| Interrupted restore plus a damaged engine | Preflight before any change; the safety snapshot remains |
| WP-2.4c adds prefixes or effects | Classify each new prefix as protected or not in §2.2; the codec test enumerates all prefixes |

**Provisional choices** (2026-12-22). The project coordinator picked the recommendation for all three so
that planning can go on. The owner has **not** decided them and can still change any of them before
implementation; none changes the stored format.

| # | Question | Provisional choice | Alternative and cost |
|---|---|---|---|
| O-1 | Protection against a wrong restore | Take a safety snapshot first; refuse while files are open unless forced | No safety snapshot: less space, but a wrong restore is final |
| O-2 | Whose permissions apply to old versions | Those stored in the snapshot; administrators only until Phase 5 | Today's permissions: safer after a later restriction, but deleted files have none, so a second rule is needed |
| O-3 | How many, and what happens when space runs out | At most 256 per dataset; never deleted automatically | Automatic deletion of the oldest: writes continue, but history disappears without a request |

Everything else here is a proposed ruling for the controller to log when the brief is accepted. §8
replaces the "preserved usage rows" wording of `WP-2.5a.md` §9; its guarantee, exact usage after every
restore, is unchanged.
